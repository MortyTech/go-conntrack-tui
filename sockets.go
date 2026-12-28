package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/sys/unix"
)

// socketInfo is a TCP connection or a connected UDP socket of this server.
type socketInfo struct {
	pid           int // 0 when no process has it
	proto         uint8
	state         string
	local, remote netip.AddrPort
	incoming      bool // a process listens on the local port
}

// socketStates are the names of the kernel's socket states, which conntrack
// numbers differently.
var socketStates = map[uint8]string{
	1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT", 5: "FIN_WAIT",
	6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 11: "CLOSING", 12: "SYN_RECV",
}

const (
	socketListen   = 10
	allStates      = 0xffffffff
	tcpDiagGetSock = 18 // TCPDIAG_GETSOCK
)

// readSockets returns the connections of all processes, also of those in the
// network namespaces of containers.
func readSockets() ([]socketInfo, error) {
	owners, namespaces := scanProcesses()

	// The namespace of this program needs no switching, so this works without
	// the privileges for that.
	sockets, err := readNamespace(owners)
	if err != nil {
		return nil, err
	}
	if current, err := os.Readlink("/proc/thread-self/ns/net"); err == nil {
		delete(namespaces, current)
	}
	if len(namespaces) == 0 {
		return sockets, nil
	}

	paths := make(chan string, len(namespaces))
	for _, path := range namespaces {
		paths <- path
	}
	close(paths)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range min(namespaceReaders, len(namespaces), runtime.NumCPU()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The thread is never unlocked, so it ends with this goroutine and
			// nothing else runs in the wrong namespace.
			runtime.LockOSThread()
			for path := range paths {
				// Containers can end at any time, and entering their namespace
				// needs privileges, so what cannot be read is left out.
				if enterNamespace(path) != nil {
					continue
				}
				if more, err := readNamespace(owners); err == nil {
					mu.Lock()
					sockets = append(sockets, more...)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return sockets, nil
}

// namespaceReaders is how many namespaces are read at the same time. For each
// one the kernel searches the TCP connections of the whole server; more readers
// than this do not make it faster.
const namespaceReaders = 2

func enterNamespace(path string) error {
	ns, err := os.Open(path)
	if err != nil {
		return err
	}
	defer ns.Close()
	return unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET)
}

// readNamespace returns the connections in the current network namespace.
func readNamespace(owners map[uint32]int) ([]socketInfo, error) {
	type listener struct {
		proto uint8
		addr  netip.AddrPort
	}
	listeners := make(map[listener]int)
	var sockets []socketInfo
	add := func(proto uint8, body []byte) {
		s, state, inode, ok := parseSocket(body)
		if !ok {
			return
		}
		s.proto, s.pid = proto, owners[inode]
		if state == socketListen || proto == unix.IPPROTO_UDP && s.remote.Port() == 0 {
			listeners[listener{proto, s.local}] = s.pid
			return
		}
		if s.state = socketStates[state]; proto == unix.IPPROTO_UDP {
			s.state = "UDP"
		}
		sockets = append(sockets, s)
	}

	// Finding the TCP connections takes the kernel longest. The older request,
	// a struct inet_diag_req, gets those of IPv4 and IPv6 in one go.
	req := make([]byte, 60)
	binary.NativeEndian.PutUint32(req[52:], allStates)
	err := netlinkDump(unix.NETLINK_SOCK_DIAG, tcpDiagGetSock, req, func(_ uint16, body []byte) {
		add(unix.IPPROTO_TCP, body)
	})
	if err != nil {
		return nil, fmt.Errorf("read TCP sockets: %w", err)
	}
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		req := make([]byte, 56) // struct inet_diag_req_v2
		req[0], req[1] = family, unix.IPPROTO_UDP
		binary.NativeEndian.PutUint32(req[4:], allStates)
		err := netlinkDump(unix.NETLINK_SOCK_DIAG, unix.SOCK_DIAG_BY_FAMILY, req, func(_ uint16, body []byte) {
			add(unix.IPPROTO_UDP, body)
		})
		// The kernel may lack IPv6 or the module for UDP.
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("read UDP sockets: %w", err)
		}
	}

	// A connection that is not accepted yet, or already closed, belongs to no
	// process. If it came in, it is counted for the process that listens.
	for i := range sockets {
		s := &sockets[i]
		for _, addr := range []netip.Addr{s.local.Addr(), netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
			if pid, ok := listeners[listener{s.proto, netip.AddrPortFrom(addr, s.local.Port())}]; ok {
				s.incoming = true
				if s.pid == 0 {
					s.pid = pid
				}
				break
			}
		}
	}
	return sockets, nil
}

// parseSocket decodes a struct inet_diag_msg.
func parseSocket(b []byte) (s socketInfo, state uint8, inode uint32, ok bool) {
	if len(b) < 72 {
		return s, 0, 0, false
	}
	addr := func(b []byte) netip.Addr {
		if len(b) == 16 {
			return netip.AddrFrom16([16]byte(b)).Unmap()
		}
		return netip.AddrFrom4([4]byte(b))
	}
	size := 16
	if b[0] == unix.AF_INET {
		size = 4
	}
	s.local = netip.AddrPortFrom(addr(b[8:8+size]), binary.BigEndian.Uint16(b[4:]))
	s.remote = netip.AddrPortFrom(addr(b[24:24+size]), binary.BigEndian.Uint16(b[6:]))
	return s, b[1], binary.NativeEndian.Uint32(b[68:]), true
}

// scanProcesses returns the process that has each socket, by inode, and a path
// to each network namespace, by name. A socket that several processes share
// belongs to the one with the lowest ID, usually their parent.
func scanProcesses() (owners map[uint32]int, namespaces map[string]string) {
	owners, namespaces = make(map[uint32]int), make(map[string]string)
	entries, _ := readNames("/proc")
	pids := make(chan int, len(entries))
	for _, name := range entries {
		if pid, err := strconv.Atoi(name); err == nil {
			pids <- pid
		}
	}
	close(pids)

	var mu sync.Mutex
	var wg sync.WaitGroup
	for range min(4, runtime.NumCPU()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pid := range pids {
				dir := filepath.Join("/proc", strconv.Itoa(pid))
				inodes := socketInodes(filepath.Join(dir, "fd"))
				if len(inodes) == 0 {
					continue
				}
				path := filepath.Join(dir, "ns/net")
				namespace, err := os.Readlink(path)

				mu.Lock()
				for _, inode := range inodes {
					if owner, ok := owners[inode]; !ok || pid < owner {
						owners[inode] = pid
					}
				}
				if err == nil {
					namespaces[namespace] = path
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return owners, namespaces
}

// socketInodes returns the sockets in a directory of file descriptors.
func socketInodes(dir string) []uint32 {
	names, err := readNames(dir)
	if err != nil {
		return nil
	}
	var inodes []uint32
	for _, name := range names {
		target, err := os.Readlink(dir + "/" + name)
		if err != nil {
			continue
		}
		if number, ok := strings.CutPrefix(target, "socket:["); ok {
			if inode, err := strconv.ParseUint(strings.TrimSuffix(number, "]"), 10, 32); err == nil {
				inodes = append(inodes, uint32(inode))
			}
		}
	}
	return inodes
}

func readNames(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// processLabel names a process in the table. fallback is used when it has
// ended already.
func processLabel(pid int, fallback string) string {
	if pid == 0 {
		return "(no process)"
	}
	name := fallback
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		name = strings.TrimSpace(string(b))
	}
	// Processes choose their names, so these could contain terminal commands.
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, name)
	return fmt.Sprintf("%s (%d)", name, pid)
}
