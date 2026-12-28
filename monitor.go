package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
)

const (
	// readBufferSize absorbs bursts of events. The kernel drops events and
	// reports ENOBUFS when this buffer is full.
	readBufferSize = 64 << 20
	reconnectDelay = time.Second

	// reloadInterval is the time between full reloads of the table. They are
	// needed because with nf_conntrack_events=2, the kernel default, there are
	// no events for connections opened while nothing was listening, such as
	// those older than this program.
	reloadInterval = 10 * time.Second
)

type trackedConnection struct {
	matchedIPs []string
	state      string
}

// flowStore holds the tracked connections by conntrack ID.
type flowStore struct {
	mu    sync.Mutex
	flows map[uint32]trackedConnection
}

func (s *flowStore) set(id uint32, conn trackedConnection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows[id] = conn
}

func (s *flowStore) remove(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.flows, id)
}

func (s *flowStore) replace(flows map[uint32]trackedConnection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows = flows
}

// counts returns the number of connections per IP and state, with the sum
// under "TOTAL", and the sorted list of states in use.
func (s *flowStore) counts() (map[string]map[string]int, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	matrix := make(map[string]map[string]int)
	seen := make(map[string]bool)
	var states []string
	for _, conn := range s.flows {
		if !seen[conn.state] {
			seen[conn.state] = true
			states = append(states, conn.state)
		}
		for _, ip := range conn.matchedIPs {
			if matrix[ip] == nil {
				matrix[ip] = make(map[string]int)
			}
			matrix[ip][conn.state]++
			matrix[ip]["TOTAL"]++
		}
	}
	sort.Strings(states)
	return matrix, states
}

// monitor keeps a flowStore in step with the kernel's conntrack table.
type monitor struct {
	matcher TargetMatcher
	flows   flowStore

	mu         sync.Mutex
	statusText string
}

func newMonitor(matcher TargetMatcher) *monitor {
	return &monitor{
		matcher: matcher,
		flows:   flowStore{flows: make(map[uint32]trackedConnection)},
	}
}

func (m *monitor) status() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusText
}

func (m *monitor) setStatus(text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusText = text
}

// session is one subscription to the kernel's conntrack events.
type session struct {
	conn   *conntrack.Conn
	events chan conntrack.Event
	errs   chan error
}

// connect subscribes to events first and then loads the current table, so
// that changes made while the table is being read are not lost.
func (m *monitor) connect() (*session, error) {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return nil, fmt.Errorf("open netlink socket: %w", err)
	}
	if err := conn.SetReadBuffer(readBufferSize); err != nil {
		conn.Close()
		return nil, fmt.Errorf("set netlink read buffer: %w", err)
	}

	// Events must be applied in order, so only one decoding worker is used.
	events := make(chan conntrack.Event, 8192)
	errs, err := conn.Listen(events, 1, netfilter.GroupsCT)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("listen for events: %w", err)
	}
	sess := &session{conn: conn, events: events, errs: errs}

	if err := m.loadTable(); err != nil {
		sess.close()
		return nil, err
	}
	return sess, nil
}

// close stops the session. It keeps draining the channels meanwhile, because
// the worker may be blocked on sending to one of them.
func (s *session) close() {
	done := make(chan struct{})
	go func() {
		s.conn.Close()
		close(done)
	}()
	for {
		select {
		case <-s.events:
		case <-s.errs:
		case <-done:
			return
		}
	}
}

// loadTable replaces the tracked connections with the kernel's current table.
func (m *monitor) loadTable() error {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return fmt.Errorf("open netlink socket: %w", err)
	}
	defer conn.Close()

	table, err := conn.Dump(nil)
	if err != nil {
		return fmt.Errorf("dump conntrack table: %w", err)
	}
	flows := make(map[uint32]trackedConnection)
	for _, flow := range table {
		if tracked, ok := m.track(flow); ok {
			flows[flow.ID] = tracked
		}
	}
	m.flows.replace(flows)
	return nil
}

// run applies events until ctx is done. When the event stream breaks, for
// example because the kernel dropped events, it reconnects and reloads the
// table.
func (m *monitor) run(ctx context.Context, sess *session) {
	for {
		err := m.consume(ctx, sess)
		sess.close()

		for {
			if ctx.Err() != nil {
				return
			}
			m.setStatus(fmt.Sprintf("reconnecting: %v", err))
			select {
			case <-ctx.Done():
				return
			case <-time.After(reconnectDelay):
			}
			if sess, err = m.connect(); err == nil {
				m.setStatus("")
				break
			}
		}
	}
}

func (m *monitor) consume(ctx context.Context, sess *session) error {
	reload := time.NewTimer(reloadInterval)
	defer reload.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event := <-sess.events:
			m.apply(event)
		case <-reload.C:
			// Events wait in the session's buffers meanwhile and are applied
			// on top of the reloaded table.
			start := time.Now()
			if err := m.loadTable(); err != nil {
				return err
			}
			// Keep the load low when the table is so large that reading it
			// takes long.
			reload.Reset(max(reloadInterval, 10*time.Since(start)))
		case err := <-sess.errs:
			if err == nil {
				err = errors.New("event stream closed")
			}
			return err
		}
	}
}

func (m *monitor) apply(event conntrack.Event) {
	if event.Flow == nil {
		return
	}
	switch event.Type {
	case conntrack.EventNew, conntrack.EventUpdate:
		if tracked, ok := m.track(*event.Flow); ok {
			m.flows.set(event.Flow.ID, tracked)
		}
	case conntrack.EventDestroy:
		m.flows.remove(event.Flow.ID)
	}
}

// track reports whether the flow matches a target, and how to count it.
func (m *monitor) track(flow conntrack.Flow) (trackedConnection, bool) {
	matched := m.matcher.getMatchedIPs(flow)
	if len(matched) == 0 {
		return trackedConnection{}, false
	}
	ips := make([]string, 0, len(matched))
	for _, ip := range matched {
		ips = append(ips, ip.String())
	}
	return trackedConnection{matchedIPs: ips, state: getFlowStateName(flow)}, true
}
