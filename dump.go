package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// flowInfo is the part of a conntrack entry that this program needs.
type flowInfo struct {
	id       uint32
	ips      [4]netip.Addr // original source and destination, reply source and destination
	proto    uint8
	isTCP    bool
	tcpState uint8
}

// Attribute and message numbers from linux/netfilter/nfnetlink_conntrack.h.
const (
	msgCtNew = unix.NFNL_SUBSYS_CTNETLINK << 8
	msgCtGet = unix.NFNL_SUBSYS_CTNETLINK<<8 | 1

	attrTupleOrig  = 1
	attrTupleReply = 2
	attrProtoInfo  = 4
	attrID         = 12

	attrTupleIP      = 1
	attrTupleProto   = 2
	attrProtoNum     = 1
	attrProtoInfoTCP = 1
	attrTCPState     = 1

	nfgenmsgLen  = 4
	attrTypeMask = 0x3fff // without the "nested" and "byte order" flags
)

// dumpFlows calls fn for every entry of the kernel's conntrack table. It
// decodes entries one by one as they arrive, so that memory use does not
// depend on the size of the table.
func dumpFlows(fn func(*flowInfo)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 10}); err != nil {
		return os.NewSyscallError("setsockopt", err)
	}

	// A zero nfgenmsg asks for all address families.
	req := make([]byte, unix.NLMSG_HDRLEN+nfgenmsgLen)
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], msgCtGet)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return os.NewSyscallError("sendto", err)
	}

	buf := make([]byte, 256<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return os.NewSyscallError("recvfrom", err)
		}
		done, err := parseDump(buf[:n], fn)
		if done || err != nil {
			return err
		}
	}
}

// parseDump decodes one datagram and reports whether the dump is complete.
func parseDump(b []byte, fn func(*flowInfo)) (bool, error) {
	for len(b) >= unix.NLMSG_HDRLEN {
		size := int(binary.NativeEndian.Uint32(b))
		if size < unix.NLMSG_HDRLEN || size > len(b) {
			return false, errors.New("malformed netlink message")
		}
		body := b[unix.NLMSG_HDRLEN:size]
		switch binary.NativeEndian.Uint16(b[4:]) {
		case unix.NLMSG_DONE, unix.NLMSG_ERROR:
			if len(body) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(body)); code < 0 {
					return true, fmt.Errorf("netlink: %w", unix.Errno(-code))
				}
			}
			return true, nil
		case msgCtNew:
			if len(body) >= nfgenmsgLen {
				var flow flowInfo
				flow.parse(body[nfgenmsgLen:])
				fn(&flow)
			}
		}
		b = b[min(align4(size), len(b)):]
	}
	return false, nil
}

func (f *flowInfo) parse(b []byte) {
	eachAttr(b, func(typ uint16, data []byte) {
		switch typ {
		case attrTupleOrig:
			f.parseTuple(data, 0)
		case attrTupleReply:
			f.parseTuple(data, 2)
		case attrProtoInfo:
			eachAttr(data, func(typ uint16, data []byte) {
				if typ != attrProtoInfoTCP {
					return
				}
				eachAttr(data, func(typ uint16, data []byte) {
					if typ == attrTCPState && len(data) > 0 {
						f.isTCP, f.tcpState = true, data[0]
					}
				})
			})
		case attrID:
			if len(data) >= 4 {
				f.id = binary.BigEndian.Uint32(data)
			}
		}
	})
}

// parseTuple stores the addresses of a tuple at f.ips[first] and the next one.
func (f *flowInfo) parseTuple(b []byte, first int) {
	eachAttr(b, func(typ uint16, data []byte) {
		switch typ {
		case attrTupleIP:
			// 1 and 2 are the IPv4 source and destination, 3 and 4 the IPv6 ones.
			eachAttr(data, func(typ uint16, data []byte) {
				if typ < 1 || typ > 4 {
					return
				}
				if addr, ok := netip.AddrFromSlice(data); ok {
					f.ips[first+int(typ-1)%2] = addr
				}
			})
		case attrTupleProto:
			eachAttr(data, func(typ uint16, data []byte) {
				if typ == attrProtoNum && len(data) > 0 {
					f.proto = data[0]
				}
			})
		}
	})
}

func eachAttr(b []byte, fn func(typ uint16, data []byte)) {
	for len(b) >= unix.NLA_HDRLEN {
		size := int(binary.NativeEndian.Uint16(b))
		if size < unix.NLA_HDRLEN || size > len(b) {
			return
		}
		fn(binary.NativeEndian.Uint16(b[2:])&attrTypeMask, b[unix.NLA_HDRLEN:size])
		b = b[min(align4(size), len(b)):]
	}
}

func align4(n int) int { return (n + 3) &^ 3 }
