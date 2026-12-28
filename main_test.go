package main

import (
	"net/netip"
	"reflect"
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

func TestApplyEvents(t *testing.T) {
	matcher, err := parseTargets("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	m := newMonitor(matcher)
	m.apply(conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 1)})
	m.apply(conntrack.Event{Type: conntrack.EventUpdate, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 3)})
	m.apply(conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(2, "10.0.0.2", "10.0.0.1", 1)})
	m.apply(conntrack.Event{Type: conntrack.EventNew, Flow: tcpFlow(3, "192.0.2.1", "192.0.2.2", 1)})

	matrix, states := m.flows.counts()
	want := map[string]map[string]int{
		"10.0.0.1": {"ESTABLISHED": 1, "SYN_SENT": 1, "TOTAL": 2},
		"10.0.0.2": {"SYN_SENT": 1, "TOTAL": 1},
	}
	if !reflect.DeepEqual(matrix, want) {
		t.Errorf("counts = %v, want %v", matrix, want)
	}
	if !reflect.DeepEqual(states, []string{"ESTABLISHED", "SYN_SENT"}) {
		t.Errorf("states = %v", states)
	}

	m.apply(conntrack.Event{Type: conntrack.EventDestroy, Flow: tcpFlow(1, "192.0.2.1", "10.0.0.1", 0)})
	m.apply(conntrack.Event{Type: conntrack.EventDestroy, Flow: tcpFlow(2, "10.0.0.2", "10.0.0.1", 0)})
	if matrix, _ := m.flows.counts(); len(matrix) != 0 {
		t.Errorf("counts after destroy = %v, want none", matrix)
	}
}
