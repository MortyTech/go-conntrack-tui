package main

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"sync"
)

// tableRow has the numbers of one IP, or of what name says. For connections, counts is indexed like
// flowStore.states and may be shorter.
type tableRow struct {
	ip     netip.Addr
	name   string // instead of the IP, for other tables
	pid    int
	total  int64
	counts []int64
}

type trackedFlow struct {
	rows  []*tableRow
	state int
}

// flowKey identifies a connection. The kernel's conntrack ID is only a 32-bit
// hash, which repeats in large tables, so it is combined with a hash of the
// original source and destination.
type flowKey uint64

var keySeed = maphash.MakeSeed()

func (f *flowInfo) key() flowKey {
	return flowKey(f.id)<<32 | flowKey(uint32(maphash.Comparable(keySeed, [2]netip.Addr(f.ips[:2]))))
}

// flowStore holds the tracked connections. The counts are
// updated with every change, so reading them does not depend on the number of
// connections.
type flowStore struct {
	mu     sync.Mutex
	flows  map[flowKey]trackedFlow
	rows   map[netip.Addr]*tableRow
	states []string
}

func newFlowStore() *flowStore {
	return &flowStore{
		flows: make(map[flowKey]trackedFlow),
		rows:  make(map[netip.Addr]*tableRow),
	}
}

func (s *flowStore) set(key flowKey, ips []netip.Addr, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeLocked(key)

	index := slices.Index(s.states, state)
	if index < 0 {
		index = len(s.states)
		s.states = append(s.states, state)
	}
	flow := trackedFlow{rows: make([]*tableRow, len(ips)), state: index}
	for i, ip := range ips {
		row := s.rows[ip]
		if row == nil {
			row = &tableRow{ip: ip}
			s.rows[ip] = row
		}
		if len(row.counts) <= index {
			row.counts = append(row.counts, make([]int64, index+1-len(row.counts))...)
		}
		row.counts[index]++
		row.total++
		flow.rows[i] = row
	}
	s.flows[key] = flow
}

func (s *flowStore) remove(key flowKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeLocked(key)
}

func (s *flowStore) removeLocked(key flowKey) {
	flow, ok := s.flows[key]
	if !ok {
		return
	}
	delete(s.flows, key)
	for _, row := range flow.rows {
		row.counts[flow.state]--
		row.total--
		if row.total == 0 {
			delete(s.rows, row.ip)
		}
	}
}

// replace takes over the contents of other, which must not be used afterwards.
func (s *flowStore) replace(other *flowStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows, s.rows, s.states = other.flows, other.rows, other.states
}

// snapshot returns a copy of the counts in no particular order, and the names
// of the states that index them.
func (s *flowStore) snapshot() ([]tableRow, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	width := len(s.states)
	rows := make([]tableRow, 0, len(s.rows))
	counts := make([]int64, len(s.rows)*width)
	for _, row := range s.rows {
		c := counts[:width:width]
		counts = counts[width:]
		copy(c, row.counts)
		rows = append(rows, tableRow{ip: row.ip, total: row.total, counts: c})
	}
	return rows, slices.Clone(s.states)
}
