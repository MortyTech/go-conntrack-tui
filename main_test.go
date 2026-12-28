package main

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ti-mo/conntrack"
)

func TestParseTargets(t *testing.T) {
	m, err := parseTargets("9.9.9.9, 1.1.1.1,172.16.0.0/16,2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ips) != 2 || len(m.subnets) != 2 {
		t.Fatalf("got %d IPs and %d subnets, want 2 and 2", len(m.ips), len(m.subnets))
	}
	for _, input := range []string{"", ",", "example.com", "10.0.0.0/33", "172.16.0.0/16.10.0.0.0/8"} {
		if _, err := parseTargets(input); err == nil {
			t.Errorf("parseTargets(%q) gave no error", input)
		}
	}
}

func tcpFlow(id uint32, src, dst string, state uint8) *conntrack.Flow {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	f := &conntrack.Flow{ID: id}
	f.TupleOrig.IP.SourceAddress, f.TupleOrig.IP.DestinationAddress = s, d
	f.TupleReply.IP.SourceAddress, f.TupleReply.IP.DestinationAddress = d, s
	f.TupleOrig.Proto.Protocol = 6
	f.ProtoInfo.TCP = &conntrack.ProtoInfoTCP{State: state}
	return f
}

func apply(m *monitor, event conntrack.Event) {
	if u, ok := m.convert(event); ok {
		u.applyTo(m.flows)
	}
}

// counts returns what the table shows: the columns, and the cells of each row.
func counts(m *monitor) [][]string {
	v := newTableView(m.flows.snapshot())
	var out [][]string
	for r := range v.GetRowCount() {
		var row []string
		for c := range v.GetColumnCount() {
			row = append(row, strings.TrimSpace(v.GetCell(r, c).Text))
		}
		out = append(out, row)
	}
	return out
}

func TestApplyEvents(t *testing.T) {
	matcher, err := parseTargets("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	m := newMonitor(matcher)
	apply(m, conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 1)})
	apply(m, conntrack.Event{Type: conntrack.EventUpdate, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 3)})
	apply(m, conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(2, "10.0.0.2", "10.0.0.1", 1)})
	apply(m, conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(3, "192.0.2.1", "192.0.2.2", 1)})

	want := [][]string{
		{"Target IP", "ESTABLISHED", "SYN_SENT", "TOTAL"},
		{"10.0.0.1", "1", "1", "2"},
		{"10.0.0.2", "0", "1", "1"},
	}
	if got := counts(m); !reflect.DeepEqual(got, want) {
		t.Errorf("table = %v, want %v", got, want)
	}

	apply(m, conntrack.Event{Type: conntrack.EventDestroy, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 0)})
	apply(m, conntrack.Event{Type: conntrack.EventDestroy, Flow: tcpFlow(2, "10.0.0.2", "10.0.0.1", 0)})
	if got := counts(m); len(got) != 1 || len(m.flows.rows) != 0 || len(m.flows.flows) != 0 {
		t.Errorf("table after destroy = %v, want only the header", got)
	}
}

// Two connections can have the same conntrack ID.
func TestRepeatedID(t *testing.T) {
	matcher, err := parseTargets("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	m := newMonitor(matcher)
	apply(m, conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 3)})
	apply(m, conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(1, "192.0.2.2", "10.0.0.1", 3)})
	if got := counts(m)[1][2]; got != "2" {
		t.Errorf("total = %s, want 2", got)
	}
	apply(m, conntrack.Event{Type: conntrack.EventDestroy, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 0)})
	if got := counts(m)[1][2]; got != "1" {
		t.Errorf("total after destroy = %s, want 1", got)
	}
}

func attr(typ uint16, data ...[]byte) []byte {
	body := slices.Concat(data...)
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(body)))
	b = append(binary.NativeEndian.AppendUint16(b, typ), body...)
	return append(b, make([]byte, align4(len(b))-len(b))...)
}

func message(typ uint16, body []byte) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	return append(append(b, make([]byte, 10)...), body...)
}

func TestParseDump(t *testing.T) {
	const nested = 0x8000
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.0.0.1")
	tuple := func(typ uint16, a, b netip.Addr) []byte {
		return attr(typ|nested,
			attr(1|nested, attr(1, a.AsSlice()), attr(2, b.AsSlice())),
			attr(2|nested, attr(1, []byte{6})))
	}
	entry := message(msgCtNew, slices.Concat(make([]byte, 4),
		tuple(attrTupleOrig, src, dst), tuple(attrTupleReply, dst, src),
		attr(attrProtoInfo|nested, attr(1|nested, attr(1, []byte{3}))),
		attr(attrID, []byte{0, 0, 1, 2})))

	var got []flowInfo
	collect := func(f *flowInfo) { got = append(got, *f) }
	done, err := parseDump(slices.Concat(entry, entry), collect)
	if done || err != nil {
		t.Fatalf("done = %v, err = %v", done, err)
	}
	want := flowInfo{id: 258, ips: [4]netip.Addr{src, dst, dst, src}, proto: 6, isTCP: true, tcpState: 3}
	if !slices.Equal(got, []flowInfo{want, want}) {
		t.Errorf("got %+v, want twice %+v", got, want)
	}

	if done, err := parseDump(message(3, make([]byte, 4)), collect); !done || err != nil {
		t.Errorf("end of dump: done = %v, err = %v", done, err)
	}
	if _, err := parseDump(message(2, []byte{0xff, 0xff, 0xff, 0xff}), collect); err == nil {
		t.Error("error message gave no error")
	}
	for n := range entry {
		parseDump(entry[:n], collect) // must not panic
	}
}
