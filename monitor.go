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

	// When events come faster than they can be followed, the counts are taken
	// from the table alone for a while. The pause before following events again
	// doubles with every failure, and starts over once they were followed for
	// longer than maxLivePause.
	minLivePause = 10 * time.Second
	maxLivePause = 60 * time.Second

	// minReloadInterval is the shortest time between full reloads of the table.
	// Events alone are not enough: with nf_conntrack_events=2, the kernel
	// default, there are none for connections opened while nothing was
	// listening, and the event for an expired connection can come much later.
	minReloadInterval = 2 * time.Second

	// The table is read more often when nothing else updates the counts.
	liveReloadFactor      = 10
	tableOnlyReloadFactor = 3
)

const statusTableOnly = "table only, too many changes to follow live"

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

// start begins following events and loads the current table. It returns a nil
// session, and no error, when there are too many events to follow already.
func (m *monitor) start() (*session, error) {
	sess, err := listen()
	if err != nil {
		return nil, err
	}
	// Events are received before the table is read, so that changes made
	// meanwhile are not lost.
	streamErr, err := m.reload(sess)
	if err != nil || streamErr != nil {
		sess.close()
		return nil, err
	}
	return sess, nil
}

// listen subscribes to conntrack events.
func listen() (*session, error) {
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
	return &session{conn: conn, events: events, errs: errs}, nil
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
// are applied at once, and again on top of the new table. The new table is also
// used when the event stream breaks meanwhile, which streamErr reports. With an
// empty session, only the table is read.
func (m *monitor) reload(sess *session) (streamErr, err error) {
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
				return streamErr, fmt.Errorf("read conntrack table: %w", err)
			}
			for _, u := range pending {
				u.applyTo(table)
			}
			m.flows.replace(table)
			return streamErr, nil
		}
	}
}

// run keeps the counts up to date until ctx is done. It follows events, and
// falls back to reading only the table while that fails, for example because an
// attack causes more events than can be handled. sess can be nil.
func (m *monitor) run(ctx context.Context, sess *session) {
	pause := minLivePause
	for {
		if sess != nil {
			m.setStatus("")
			start := time.Now()
			m.consume(ctx, sess)
			sess.close()
			if time.Since(start) > maxLivePause {
				pause = minLivePause
			}
		}
		m.setStatus(statusTableOnly)
		if !m.pollTable(ctx, pause) {
			return
		}
		pause = min(2*pause, maxLivePause)

		var err error
		if sess, err = m.start(); err != nil {
			m.setStatus(fmt.Sprintf("error: %v", err))
		}
	}
}

// pollTable reads the table repeatedly for the given time. It returns false
// when ctx is done.
func (m *monitor) pollTable(ctx context.Context, d time.Duration) bool {
	end := time.After(d)
	next := time.After(0)
	for {
		select {
		case <-ctx.Done():
			return false
		case <-end:
			return true
		case <-next:
			start := time.Now()
			if _, err := m.reload(&session{}); err != nil {
				m.setStatus(fmt.Sprintf("error: %v", err))
			} else {
				m.setStatus(statusTableOnly)
			}
			next = time.After(reloadDelay(start, tableOnlyReloadFactor))
		}
	}
}

// reloadDelay returns the time to wait after a reload that began at start: a
// multiple of the time it took, to keep the load low when the table is large.
func reloadDelay(start time.Time, factor time.Duration) time.Duration {
	return max(minReloadInterval, factor*time.Since(start))
}

// consume applies events, and reloads the table regularly, until ctx is done or
// something fails.
func (m *monitor) consume(ctx context.Context, sess *session) {
	reload := time.NewTimer(minReloadInterval)
	defer reload.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case event := <-sess.events:
			if u, ok := m.convert(event); ok {
				u.applyTo(m.flows)
			}
		case <-reload.C:
			start := time.Now()
			if streamErr, err := m.reload(sess); streamErr != nil || err != nil {
				return
			}
			reload.Reset(reloadDelay(start, liveReloadFactor))
		case <-sess.errs:
			return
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
