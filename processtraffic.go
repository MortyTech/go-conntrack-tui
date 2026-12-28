package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// processCount is what a process sent and received, and the name of the thread
// that did so first.
type processCount struct {
	Sent, Received uint64
	Name           [16]byte
}

// processMeter measures the traffic of each process. BPF programs run when a
// process sends or receives on a network socket, and count the bytes in the
// kernel. This is the data of the process: without packet headers, and without
// traffic that is only forwarded.
type processMeter struct {
	counts *ebpf.Map
	open   []io.Closer

	last     map[uint64]processCount
	lastTime time.Time
	rows     []tableRow
}

// socketFunctions are the kernel functions through which all sending and
// receiving on IPv4 and IPv6 sockets passes.
var socketFunctions = []struct {
	name     string
	args     int16
	flags    int16 // the argument with the MSG_ flags, or -1
	received bool
	optional bool
}{
	{name: "inet_sendmsg", args: 3, flags: -1},
	{name: "inet6_sendmsg", args: 3, flags: -1, optional: true},
	{name: "inet_recvmsg", args: 4, flags: 3, received: true},
	{name: "inet6_recvmsg", args: 4, flags: 3, received: true, optional: true},
	{name: "tcp_splice_read", args: 5, flags: -1, received: true, optional: true},
	{name: "inet_sendpage", args: 5, flags: -1, optional: true}, // sendfile, before Linux 6.5
}

func openProcessMeter() (*processMeter, error) {
	_ = rlimit.RemoveMemlock()

	counts, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "process_traffic",
		Type:       ebpf.LRUHash,
		KeySize:    8,
		ValueSize:  32,
		MaxEntries: 1 << 16,
	})
	if err != nil {
		return nil, fmt.Errorf("create BPF map: %w", err)
	}
	m := &processMeter{counts: counts, open: []io.Closer{counts}}

	// The kernel waits a while for each function, so attach to all at once.
	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	for _, fn := range socketFunctions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			opened, err := attachProcessProgram(fn.name, processProgram(counts.FD(), fn.args, fn.flags, fn.received))
			mu.Lock()
			defer mu.Unlock()
			m.open = append(m.open, opened...)
			// An optional function that is not found is not in this kernel.
			if err != nil && !(fn.optional && errors.Is(err, ebpf.ErrNotSupported)) {
				errs = append(errs, fmt.Errorf("attach to %s: %w", fn.name, err))
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		m.close()
		return nil, errs[0]
	}
	// Counting began while the other functions were still being attached.
	if m.last, err = readMap[uint64, processCount](counts, 0); err != nil {
		m.close()
		return nil, err
	}
	m.lastTime = time.Now()
	return m, nil
}

func attachProcessProgram(function string, insns asm.Instructions) ([]io.Closer, error) {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "count_process",
		Type:         ebpf.Tracing,
		AttachType:   ebpf.AttachTraceFExit,
		AttachTo:     function,
		Instructions: insns,
		License:      "Dual MIT/GPL", // the kernel requires GPL for tracing
	})
	if err != nil {
		return nil, err
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: prog, AttachType: ebpf.AttachTraceFExit})
	if err != nil {
		prog.Close()
		return nil, err
	}
	return []io.Closer{prog, l}, nil
}

func (m *processMeter) close() {
	for i := len(m.open) - 1; i >= 0; i-- {
		m.open[i].Close()
	}
}

// processProgram adds the result of a socket function, which is the number of
// bytes if it is positive, to the count of the current process. The program
// gets the function's arguments and then its result, 8 bytes each.
func processProgram(mapFD int, args, flags int16, received bool) asm.Instructions {
	const (
		// Offsets from the frame pointer.
		key   = -8
		value = key - 32
	)
	var field int16
	if received {
		field = 8
	}

	insns := asm.Instructions{
		asm.LoadMem(asm.R7, asm.R1, 8*args, asm.DWord),
		asm.LSh.Imm(asm.R7, 32), // the result is an int
		asm.ArSh.Imm(asm.R7, 32),
		asm.JSLE.Imm(asm.R7, 0, "exit"),
	}
	if flags >= 0 {
		insns = append(insns,
			asm.LoadMem(asm.R2, asm.R1, 8*flags, asm.DWord),
			asm.And.Imm(asm.R2, 2), // MSG_PEEK: the data is received again later
			asm.JNE.Imm(asm.R2, 0, "exit"),
		)
	}
	return append(insns,
		asm.FnGetCurrentPidTgid.Call(),
		asm.RSh.Imm(asm.R0, 32),
		asm.StoreMem(asm.RFP, key, asm.R0, asm.DWord),
		asm.LoadMapPtr(asm.R1, mapFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, key),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "new"),
		asm.AddAtomic.Mem(asm.R0, asm.R7, asm.DWord, field),
		asm.Ja.Label("exit"),

		asm.Mov.Imm(asm.R1, 0).WithSymbol("new"),
		asm.StoreMem(asm.RFP, value, asm.R1, asm.DWord),
		asm.StoreMem(asm.RFP, value+8, asm.R1, asm.DWord),
		asm.StoreMem(asm.RFP, value+field, asm.R7, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, value+16),
		asm.Mov.Imm(asm.R2, 16),
		asm.FnGetCurrentComm.Call(),
		asm.LoadMapPtr(asm.R1, mapFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, key),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, value),
		asm.Mov.Imm(asm.R4, 1), // BPF_NOEXIST
		asm.FnMapUpdateElem.Call(),

		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
}

// sample returns the current rates of each process, in the order of
// processColumns.
func (m *processMeter) sample() ([]tableRow, error) {
	now := time.Now()
	elapsed := now.Sub(m.lastTime)
	if elapsed < minSampleTime {
		return m.rows, nil
	}
	counts, err := readMap[uint64, processCount](m.counts, len(m.last))
	if err != nil {
		return nil, err
	}
	m.rows = nil
	for pid, a := range counts {
		b := m.last[pid]
		if a == b {
			continue
		}
		sent := 8 * perSecond(b.Sent, a.Sent, elapsed)
		received := 8 * perSecond(b.Received, a.Received, elapsed)
		name, _, _ := bytes.Cut(a.Name[:], []byte{0})
		m.rows = append(m.rows, tableRow{
			name:   processLabel(int(pid), string(name)),
			pid:    int(pid),
			total:  sent + received,
			counts: []int64{sent, received},
		})
	}
	m.last, m.lastTime = counts, now
	return m.rows, nil
}
