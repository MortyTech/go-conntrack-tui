package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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

	// minReloadInterval is the shortest time between full reloads of the table.
	// Events alone are not enough: with nf_conntrack_events=2, the kernel
	// default, there are none for connections opened while nothing was
	// listening, and the event for an expired connection can come much later.
	minReloadInterval = 2 * time.Second
)

// monitor keeps a flowStore in step with the kernel's conntrack table.
type monitor struct {
	matcher TargetMatcher
	flows   *flowStore

	mu         sync.Mutex
	statusText string
}

func newMonitor(matcher TargetMatcher) *monitor {
	return &monitor{
		matcher: matcher,
		flows:   newFlowStore(),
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

	if err := m.reload(sess); err != nil {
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

// reload replaces the tracked connections with the kernel's current table. The
// table can take a while to read, so events are still received meanwhile: they
// are applied at once, and again on top of the new table.
func (m *monitor) reload(sess *session) error {
	table := newFlowStore()
	loaded := make(chan error, 1)
	go func() {
		loaded <- dumpFlows(func(flow *flowInfo) {
			if u, ok := m.track(flow); ok {
				u.applyTo(table)
			}
		})
	}()

	var pending []update
	var streamErr error
	for {
		select {
		case event := <-sess.events:
			if u, ok := m.convert(event); ok {
				u.applyTo(m.flows)
				pending = append(pending, u)
			}
		case err := <-sess.errs:
			streamErr = streamError(err)
		case err := <-loaded:
			if err != nil {
				return fmt.Errorf("read conntrack table: %w", err)
			}
			if streamErr != nil {
				return streamErr
			}
			for _, u := range pending {
				u.applyTo(table)
			}
			m.flows.replace(table)
			return nil
		}
	}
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
	reload := time.NewTimer(minReloadInterval)
	defer reload.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event := <-sess.events:
			if u, ok := m.convert(event); ok {
				u.applyTo(m.flows)
			}
		case <-reload.C:
			start := time.Now()
			if err := m.reload(sess); err != nil {
				return err
			}
			// Keep the load low when the table is so large that reading it
			// takes long.
			reload.Reset(max(minReloadInterval, 10*time.Since(start)))
		case err := <-sess.errs:
			return streamError(err)
		}
	}
}

func streamError(err error) error {
	if err == nil {
		return errors.New("event stream closed")
	}
	return err
}

// update is a change to one tracked connection. No IPs means that it is gone.
type update struct {
	key   flowKey
	ips   []netip.Addr
	state string
}

func (u update) applyTo(s *flowStore) {
	if len(u.ips) == 0 {
		s.remove(u.key)
		return
	}
	s.set(u.key, u.ips, u.state)
}

// convert reports whether the event matters, and the change it makes.
func (m *monitor) convert(event conntrack.Event) (update, bool) {
	if event.Flow == nil {
		return update{}, false
	}
	f := event.Flow
	info := flowInfo{
		id: f.ID,
		ips: [4]netip.Addr{
			f.TupleOrig.IP.SourceAddress, f.TupleOrig.IP.DestinationAddress,
			f.TupleReply.IP.SourceAddress, f.TupleReply.IP.DestinationAddress,
		},
		proto: f.TupleOrig.Proto.Protocol,
	}
	if f.ProtoInfo.TCP != nil {
		info.isTCP, info.tcpState = true, f.ProtoInfo.TCP.State
	}
	u, ok := m.track(&info)
	switch event.Type {
	case conntrack.EventNew, conntrack.EventUpdate:
		return u, ok
	case conntrack.EventDestroy:
		return update{key: info.key()}, ok
	}
	return update{}, false
}

// track reports whether the flow matches a target, and how to count it.
func (m *monitor) track(flow *flowInfo) (update, bool) {
	ips := m.matcher.match(flow.ips)
	if len(ips) == 0 {
		return update{}, false
	}
	return update{key: flow.key(), ips: ips, state: flow.stateName()}, true
}
