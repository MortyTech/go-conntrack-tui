package main

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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
	rows, states := m.flows.snapshot()
	v := newConnectionView(rows, states, sorting{column: totalColumn})
	var out [][]string
	for r := range v.GetRowCount() {
		var row []string
		for c := range v.GetColumnCount() {
			row = append(row, strings.TrimRight(v.GetCell(r, c).Text, " ▼"))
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

func TestFilterRows(t *testing.T) {
	for filter, want := range map[string]string{
		"172.16.":       "172.16.0.1 172.16.9.9",
		"172.16.0.0/24": "172.16.0.1",
		"172.16.0.0/":   "",
		"172.16.0.1/":   "172.16.0.1",
		"9.9":           "9.9.9.9 172.16.9.9",
		"2001:DB8":      "2001:db8::1",
		"2001:db8::/32": "2001:db8::1",
		"nothing":       "",
	} {
		var rows []ipRow
		for _, ip := range []string{"172.16.0.1", "9.9.9.9", "172.16.9.9", "2001:db8::1"} {
			rows = append(rows, ipRow{ip: netip.MustParseAddr(ip)})
		}
		var got []string
		for _, row := range filterRows(rows, filter) {
			got = append(got, row.ip.String())
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("filter %q gave %q, want %q", filter, s, want)
		}
	}
}

func TestTrafficRates(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.1").As16()
	eth, bond := trafficKey{Interface: 1, IP: ip}, trafficKey{Interface: 2, IP: ip}
	other := trafficKey{Interface: 1, IP: netip.MustParseAddr("10.0.0.2").As16()}
	before := map[trafficKey]trafficCount{
		eth:   {SentBytes: 1000, SentPackets: 10},
		bond:  {SentBytes: 1000, SentPackets: 10},
		other: {SentBytes: 500, SentPackets: 5},
	}
	after := map[trafficKey]trafficCount{
		eth:   {SentBytes: 3000, SentPackets: 30, ReceivedBytes: 200, ReceivedPackets: 2},
		bond:  {SentBytes: 3000, SentPackets: 30, ReceivedBytes: 200, ReceivedPackets: 2},
		other: {SentBytes: 500, SentPackets: 5},
	}
	rows := trafficRates(before, after, 2*time.Second)
	if len(rows) != 1 || rows[0].ip.String() != "10.0.0.1" || rows[0].total != 8800 ||
		!slices.Equal(rows[0].counts, []int64{8000, 800, 10, 1}) {
		t.Errorf("rows = %+v", rows)
	}
}

func TestFormatBits(t *testing.T) {
	for n, want := range map[int64]string{
		0: "0 bps", 999: "999 bps", 1500: "1.5 Kbps", 999_999: "1.0 Mbps",
		2_340_000_000: "2.3 Gbps", 1_200_000_000_000: "1.2 Tbps",
	} {
		if got := formatBits(n); got != want {
			t.Errorf("formatBits(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestTrafficWidth(t *testing.T) {
	var want []int
	for _, n := range []int64{0, 7, 999, 1500, 999_949, 88_000_000, 999_900_000, 40_000_000_000} {
		v := newTrafficView([]ipRow{{
			ip: netip.MustParseAddr("10.0.0.1"), total: n, counts: []int64{n, n, n / 1000, n / 1000},
		}}, sorting{column: []string{totalColumn, "SENT", ipColumn, "RECEIVED pps"}[n%4]})
		for r := range v.GetRowCount() {
			var got []int
			for c := range v.GetColumnCount() {
				got = append(got, utf8.RuneCountInString(v.GetCell(r, c).Text))
			}
			if want == nil {
				want = got
			}
			if !slices.Equal(got, want) {
				t.Errorf("rate %d, row %d: widths %v, want %v", n, r, got, want)
			}
		}
	}
}

func TestSorting(t *testing.T) {
	view := func(by sorting) *tableView {
		return newConnectionView([]ipRow{
			{ip: netip.MustParseAddr("10.0.0.10"), total: 9, counts: []int64{9, 0, 0}},
			{ip: netip.MustParseAddr("10.0.0.9"), total: 5, counts: []int64{1, 4, 0}},
			{ip: netip.MustParseAddr("10.0.0.1"), total: 5, counts: []int64{5, 0, 0}},
		}, []string{"UDP", "SYN_RECV", "CLOSE"}, by)
	}
	for _, test := range []struct {
		by      sorting
		ips     string
		header  string
		columns string
	}{
		{sorting{totalColumn, false}, "10 1 9", "TOTAL▼", "SYN_RECV UDP TOTAL"},
		{sorting{totalColumn, true}, "1 9 10", "TOTAL▲", "SYN_RECV UDP TOTAL"},
		{sorting{"SYN_RECV", false}, "9 10 1", "SYN_RECV▼", "SYN_RECV UDP TOTAL"},
		{sorting{ipColumn, false}, "1 9 10", "Target IP▲", "SYN_RECV UDP TOTAL"},
		{sorting{ipColumn, true}, "10 9 1", "Target IP▼", "SYN_RECV UDP TOTAL"},
		// The sorted column stays while it has no connections, or no longer exists.
		{sorting{"CLOSE", false}, "10 1 9", "CLOSE▼", "CLOSE SYN_RECV UDP TOTAL"},
		{sorting{"LAST_ACK", false}, "10 1 9", "LAST_ACK▼", "LAST_ACK SYN_RECV UDP TOTAL"},
	} {
		v := view(test.by)
		var ips []string
		for _, row := range v.rows {
			ips = append(ips, strings.TrimPrefix(row.ip.String(), "10.0.0."))
		}
		if got := strings.Join(ips, " "); got != test.ips {
			t.Errorf("%v: order %q, want %q", test.by, got, test.ips)
		}
		if got := strings.TrimSpace(v.GetCell(0, v.sortedColumn()).Text); got != test.header {
			t.Errorf("%v: header %q, want %q", test.by, got, test.header)
		}
		if got := strings.Join(v.names()[1:], " "); got != test.columns {
			t.Errorf("%v: columns %q, want %q", test.by, got, test.columns)
		}
	}

	v := view(sorting{column: totalColumn}) // widths 15, 9, 5 and 6
	for width, want := range map[int]int{100: 0, 39: 0, 38: 1, 29: 1, 28: 2, 5: 2} {
		if got := v.scrollTo(3, width); got != want {
			t.Errorf("scrollTo(3, %d) = %d, want %d", width, got, want)
		}
	}
}
