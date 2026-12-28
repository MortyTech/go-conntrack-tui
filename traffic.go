package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
	"github.com/gdamore/tcell/v2"
	"golang.org/x/sys/unix"
)

// maxTrafficEntries limits the kernel memory used while an attack comes from
// very many addresses. The least recently used ones are dropped first.
const maxTrafficEntries = 1 << 18

// minSampleTime is the shortest time to measure a rate over. When asked
// earlier, for example because the user typed, the last rates are returned.
const minSampleTime = 900 * time.Millisecond

// trafficKey counts each interface and direction on its own, because the
// kernel sees the same packet several times: on a bond and its members, on
// both sides of a bridge, or going out of and into the loopback interface.
type trafficKey struct {
	Interface uint32
	Outgoing  uint32
	IP        [16]byte
}

type trafficCount struct {
	SentBytes, SentPackets, ReceivedBytes, ReceivedPackets uint64
}

// trafficMeter measures the traffic of each IP. A BPF program on a packet
// socket counts in the kernel and then drops the socket's copy, so that no
// packets are passed to this program.
type trafficMeter struct {
	fd     int
	counts *ebpf.Map

	last     map[trafficKey]trafficCount
	lastTime time.Time
	rows     []tableRow
}

func openTrafficMeter() (*trafficMeter, error) {
	// Only needed, and possible, on some kernels: loading reports the problem.
	_ = rlimit.RemoveMemlock()

	counts, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "traffic",
		Type:       ebpf.LRUHash,
		KeySize:    24,
		ValueSize:  32,
		MaxEntries: maxTrafficEntries,
	})
	if err != nil {
		return nil, fmt.Errorf("create BPF map: %w", err)
	}
	m := &trafficMeter{fd: -1, counts: counts, lastTime: time.Now()}
	if err := m.attach(); err != nil {
		m.close()
		return nil, err
	}
	return m, nil
}

func (m *trafficMeter) attach() error {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "count_traffic",
		Type:         ebpf.SocketFilter,
		Instructions: trafficProgram(m.counts.FD()),
		License:      "MIT",
	})
	if err != nil {
		return fmt.Errorf("load BPF program: %w", err)
	}
	defer prog.Close() // the socket keeps it

	// The socket receives nothing until it is bound, so the program sees every
	// packet. SOCK_DGRAM makes packets start at the IP header.
	m.fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open packet socket: %w", err)
	}
	if err := unix.SetsockoptInt(m.fd, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, prog.FD()); err != nil {
		return fmt.Errorf("attach BPF program: %w", err)
	}
	if err := unix.Bind(m.fd, &unix.SockaddrLinklayer{Protocol: networkOrder(unix.ETH_P_ALL)}); err != nil {
		return fmt.Errorf("bind packet socket: %w", err)
	}
	return nil
}

func (m *trafficMeter) close() {
	if m.fd >= 0 {
		unix.Close(m.fd)
	}
	m.counts.Close()
}

// networkOrder converts v between the host's and the network's byte order.
func networkOrder(v uint16) uint16 {
	return binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, v))
}

// trafficProgram adds the length of each IP packet to the counts of its source
// and destination address.
func trafficProgram(mapFD int) asm.Instructions {
	const (
		// Offsets in struct __sk_buff.
		skbLen, skbPktType, skbProtocol, skbIfindex = 0, 4, 16, 40

		// Offsets from the frame pointer.
		key      = -24
		keyIP    = key + 8
		value    = key - 32
		sent     = 0  // in trafficCount
		received = 16 // in trafficCount
		exit     = "exit"
	)
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R7, asm.R6, skbLen, asm.Word),
		asm.LoadMem(asm.R8, asm.R6, skbProtocol, asm.Word),
		asm.LoadMem(asm.R1, asm.R6, skbIfindex, asm.Word),
		asm.StoreMem(asm.RFP, key, asm.R1, asm.Word),
		asm.LoadMem(asm.R1, asm.R6, skbPktType, asm.Word),
		asm.Mov.Imm(asm.R2, 0),
		asm.JNE.Imm(asm.R1, unix.PACKET_OUTGOING, "direction"),
		asm.Mov.Imm(asm.R2, 1),
		asm.StoreMem(asm.RFP, key+4, asm.R2, asm.Word).WithSymbol("direction"),
		asm.JEq.Imm(asm.R8, int32(networkOrder(unix.ETH_P_IP)), "ipv4"),
		asm.JEq.Imm(asm.R8, int32(networkOrder(unix.ETH_P_IPV6)), "ipv6"),
		asm.Ja.Label(exit),
	}

	// count reads the address at offset in the packet into the key, and updates
	// the two counters at field.
	count := func(name string, offset int32, size int32, field int16) {
		block := asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Mov.Imm(asm.R2, offset),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, keyIP+16-size),
			asm.Mov.Imm(asm.R4, size),
			asm.FnSkbLoadBytes.Call(),
			asm.JNE.Imm(asm.R0, 0, exit),

			asm.LoadMapPtr(asm.R1, mapFD),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, key),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, name+"_new"),
			asm.Mov.Reg(asm.R1, asm.R7),
			asm.AddAtomic.Mem(asm.R0, asm.R1, asm.DWord, field),
			asm.Mov.Imm(asm.R1, 1),
			asm.AddAtomic.Mem(asm.R0, asm.R1, asm.DWord, field+8),
			asm.Ja.Label(name + "_done"),

			asm.Mov.Imm(asm.R1, 0).WithSymbol(name + "_new"),
		}
		for i := int16(0); i < 32; i += 8 {
			block = append(block, asm.StoreMem(asm.RFP, value+i, asm.R1, asm.DWord))
		}
		block = append(block,
			asm.StoreMem(asm.RFP, value+field, asm.R7, asm.DWord),
			asm.Mov.Imm(asm.R1, 1),
			asm.StoreMem(asm.RFP, value+field+8, asm.R1, asm.DWord),
			asm.LoadMapPtr(asm.R1, mapFD),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, key),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, value),
			asm.Mov.Imm(asm.R4, 1), // BPF_NOEXIST
			asm.FnMapUpdateElem.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol(name+"_done"),
		)
		insns = append(insns, block...)
	}

	// IPv4 addresses are stored in their IPv6-mapped form, ::ffff:a.b.c.d.
	insns = append(insns,
		asm.Mov.Imm(asm.R1, 0).WithSymbol("ipv4"),
		asm.StoreMem(asm.RFP, keyIP, asm.R1, asm.DWord),
		asm.StoreMem(asm.RFP, keyIP+8, asm.R1, asm.Half),
		asm.StoreImm(asm.RFP, keyIP+10, -1, asm.Half),
	)
	count("ipv4_source", 12, 4, sent)
	count("ipv4_destination", 16, 4, received)
	insns = append(insns, asm.Ja.Label(exit), asm.Mov.Imm(asm.R0, 0).WithSymbol("ipv6"))
	count("ipv6_source", 8, 16, sent)
	count("ipv6_destination", 24, 16, received)

	return append(insns,
		asm.Mov.Imm(asm.R0, 0).WithSymbol(exit), // keep nothing of the packet
		asm.Return(),
	)
}

// sample returns the current rates of each IP, in the order of
// trafficColumns.
func (m *trafficMeter) sample() ([]tableRow, error) {
	now := time.Now()
	elapsed := now.Sub(m.lastTime)
	if elapsed < minSampleTime {
		return m.rows, nil
	}
	counts, err := readMap[trafficKey, trafficCount](m.counts, len(m.last))
	if err != nil {
		return nil, err
	}
	m.rows = trafficRates(m.last, counts, elapsed)
	m.last, m.lastTime = counts, now
	return m.rows, nil
}

// readMap returns the contents of a BPF map, which had about size entries.
func readMap[K comparable, V any](m *ebpf.Map, size int) (map[K]V, error) {
	const batch = 8192
	counts := make(map[K]V, size)
	keys, values := make([]K, batch), make([]V, batch)
	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookup(&cursor, keys, values, nil)
		for i := range n {
			counts[keys[i]] = values[i]
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return counts, nil
		}
		if err != nil {
			break // not supported before Linux 5.6
		}
	}

	var key K
	var value V
	entries := m.Iterate()
	for entries.Next(&key, &value) {
		counts[key] = value
	}
	// Entries that are replaced while reading can end it early.
	if err := entries.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, fmt.Errorf("read BPF map: %w", err)
	}
	return counts, nil
}

// perSecond returns the rate at which a counter grew.
func perSecond(before, after uint64, elapsed time.Duration) int64 {
	if after < before {
		before = 0 // the entry was dropped and made again
	}
	return int64(float64(after-before) / elapsed.Seconds())
}

// trafficRates returns the rates between two readings. For each IP it takes the
// interface with the highest rate, not the sum, because the same packets can
// pass several interfaces.
func trafficRates(before, after map[trafficKey]trafficCount, elapsed time.Duration) []tableRow {
	rates := make(map[[16]byte]*[4]int64)
	for key, a := range after {
		b := before[key]
		if a == b {
			continue
		}
		rate := rates[key.IP]
		if rate == nil {
			rate = new([4]int64)
			rates[key.IP] = rate
		}
		rate[0] = max(rate[0], 8*perSecond(b.SentBytes, a.SentBytes, elapsed))
		rate[1] = max(rate[1], 8*perSecond(b.ReceivedBytes, a.ReceivedBytes, elapsed))
		rate[2] = max(rate[2], perSecond(b.SentPackets, a.SentPackets, elapsed))
		rate[3] = max(rate[3], perSecond(b.ReceivedPackets, a.ReceivedPackets, elapsed))
	}

	rows := make([]tableRow, 0, len(rates))
	for ip, rate := range rates {
		rows = append(rows, tableRow{ip: netip.AddrFrom16(ip).Unmap(), total: rate[0] + rate[1], counts: rate[:]})
	}
	return rows
}

const (
	bitsWidth = len("999.9 Mbps") // the longest result of formatBits
	ppsWidth  = len("RECEIVED pps") + 1
)

// The widths are fixed, so that the table does not move while rates change.
var trafficColumns = []column{
	{name: "SENT", value: count(0), format: formatBits, width: bitsWidth, right: true, color: tcell.ColorGreen},
	{name: "RECEIVED", value: count(1), format: formatBits, width: bitsWidth, right: true, color: tcell.ColorGreen},
	{name: "SENT pps", value: count(2), format: formatNumber, width: ppsWidth, right: true, color: tcell.ColorGreen},
	{name: "RECEIVED pps", value: count(3), format: formatNumber, width: ppsWidth, right: true, color: tcell.ColorGreen},
	{name: totalColumn, value: total, format: formatBits, width: bitsWidth, right: true, color: tcell.ColorAqua},
}

var processColumns = []column{trafficColumns[0], trafficColumns[1], trafficColumns[4]}

func formatBits(n int64) string {
	value := float64(n)
	for _, unit := range []string{"bps", "Kbps", "Mbps", "Gbps"} {
		if value < 999.95 {
			if unit == "bps" {
				return fmt.Sprintf("%d bps", n)
			}
			return fmt.Sprintf("%.1f %s", value, unit)
		}
		value /= 1000
	}
	return fmt.Sprintf("%.1f Tbps", value)
}
