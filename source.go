package main

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/rivo/tview"
)

// mode selects one of the four tables.
type mode struct {
	traffic   bool // traffic instead of connections
	processes bool // for each process instead of each IP
}

// detail selects the connections of a single IP or process.
type detail struct {
	open bool
	ip   netip.Addr // invalid for a process
	pid  int
	name string
}

// options are what the user chose with flags and the keyboard.
type options struct {
	filter   string
	mode     mode
	detail   detail
	sortings [5]sorting // each table keeps its own
}

func newOptions(m mode) options {
	o := options{mode: m}
	for i := range o.sortings {
		o.sortings[i].column = totalColumn
	}
	return o
}

// sorting returns the sorting of the table that is shown.
func (o *options) sorting() *sorting {
	i := 0
	if o.mode.traffic {
		i++
	}
	if o.mode.processes {
		i += 2
	}
	if o.detail.open {
		i = 4
	}
	return &o.sortings[i]
}

// meter measures traffic between two calls of sample. The rows are only valid
// until the next call, and must not be changed.
type meter interface {
	sample() ([]tableRow, error)
	close()
}

// source makes the tables. Everything but the counts of conntrack is only read
// while it is shown.
type source struct {
	mon *monitor

	meter     meter
	meterMode mode
}

func (s *source) close() {
	if s.meter != nil {
		s.meter.close()
		s.meter = nil
	}
}

// opening reports whether load must first start a meter, which can take a
// moment.
func (s *source) opening(opts options) bool {
	return opts.mode.traffic && !opts.detail.open && (s.meter == nil || s.meterMode != opts.mode)
}

// load returns the table that opts select, and its title. After an error the
// table is empty and the title tells what is wrong.
func (s *source) load(opts options) (*tableView, string, error) {
	traffic := opts.mode.traffic && !opts.detail.open
	if s.meter != nil && (!traffic || s.meterMode != opts.mode) {
		go s.meter.close() // the kernel can take a second for this
		s.meter = nil
	}

	var rows []tableRow
	var states []string
	var err error
	title, label, status := "", ipColumn, ""
	switch {
	case opts.detail.open:
		title, label = "Connections of "+opts.detail.name, "Connection"
		rows, states, err = connectionsOf(opts.detail)
	case traffic:
		title = "Traffic by IP"
		if opts.mode.processes {
			title, label = "Traffic by process", processColumn
			if !s.mon.matcher.all {
				status = "all IPs, targets do not apply"
			}
		}
		if s.meter == nil {
			status = "measuring"
			err = s.openMeter(opts.mode)
		}
		if err == nil {
			rows, err = s.meter.sample()
			rows = slices.Clone(rows)
		}
		if !opts.mode.processes {
			rows = slices.DeleteFunc(rows, func(r tableRow) bool { return !s.mon.matcher.contains(r.ip) })
		}
	case opts.mode.processes:
		title, label = "Connections by process", processColumn
		rows, states, err = processConnections(&s.mon.matcher)
		if os.Geteuid() != 0 {
			status = "run as root to see all processes"
		}
	default:
		title, status = "Connections by IP", s.mon.status()
		rows, states = s.mon.flows.snapshot()
	}
	if err != nil {
		status = fmt.Sprintf("error: %v", err)
	}

	parts := []string{tview.Escape(title)}
	if usage := conntrackUsage("/proc/sys/net/netfilter"); usage != "" {
		parts = append(parts, usage)
	}
	parts = append(parts, "sorted by "+opts.sorting().column)
	if status != "" {
		parts = append(parts, tview.Escape(status))
	}
	if opts.filter != "" && !opts.detail.open {
		all := len(rows)
		rows = filterRows(rows, opts.filter)
		parts = append(parts, fmt.Sprintf("filter: %s (%d of %d)", tview.Escape(opts.filter), len(rows), all))
	}

	var view *tableView
	switch {
	case !traffic:
		view = newConnectionView(label, rows, states, *opts.sorting())
	case opts.mode.processes:
		view = newTableView(label, rows, processColumns, *opts.sorting())
	default:
		view = newTableView(label, rows, trafficColumns, *opts.sorting())
	}
	return view, " " + strings.Join(parts, " - ") + " ", err
}

func (s *source) openMeter(m mode) error {
	if m.processes {
		pm, err := openProcessMeter()
		if err != nil {
			return err
		}
		s.meter = pm
	} else {
		tm, err := openTrafficMeter()
		if err != nil {
			return err
		}
		s.meter = tm
	}
	s.meterMode = m
	return nil
}

// conntrackUsage describes how full the conntrack table is. A full table makes
// the kernel drop new connections, so a high usage is shown in red.
func conntrackUsage(dir string) string {
	read := func(name string) int {
		b, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			return 0
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
	count, limit := read("nf_conntrack_count"), read("nf_conntrack_max")
	if limit == 0 {
		return ""
	}
	percent := float64(count) * 100 / float64(limit)
	text := fmt.Sprintf("conntrack %d/%d (%.1f%%)", count, limit, percent)
	if percent >= 80 {
		return "[red]" + text + "[-]"
	}
	return text
}

// stateCounter counts connections by a name and their state.
type stateCounter struct {
	rows   map[string]*tableRow
	states []string
}

func (c *stateCounter) add(name string, pid int, state string) {
	index := slices.Index(c.states, state)
	if index < 0 {
		index = len(c.states)
		c.states = append(c.states, state)
	}
	row := c.rows[name]
	if row == nil {
		if c.rows == nil {
			c.rows = make(map[string]*tableRow)
		}
		row = &tableRow{name: name, pid: pid}
		c.rows[name] = row
	}
	if len(row.counts) <= index {
		row.counts = append(row.counts, make([]int64, index+1-len(row.counts))...)
	}
	row.counts[index]++
	row.total++
}

func (c *stateCounter) result() ([]tableRow, []string) {
	rows := make([]tableRow, 0, len(c.rows))
	for _, row := range c.rows {
		row.counts = append(row.counts, make([]int64, len(c.states)-len(row.counts))...)
		rows = append(rows, *row)
	}
	return rows, c.states
}

// processConnections counts the connections of each process that involve a
// target.
func processConnections(targets *TargetMatcher) ([]tableRow, []string, error) {
	sockets, err := readSockets()
	if err != nil {
		return nil, nil, err
	}
	labels := make(map[int]string)
	var counter stateCounter
	for _, s := range sockets {
		if !targets.contains(s.local.Addr()) && !targets.contains(s.remote.Addr()) {
			continue
		}
		label, ok := labels[s.pid]
		if !ok {
			label = processLabel(s.pid, "?")
			labels[s.pid] = label
		}
		counter.add(label, s.pid, s.state)
	}
	rows, states := counter.result()
	return rows, states, nil
}

// connectionsOf counts the connections of an IP or a process by the two
// addresses and the port that they were opened to.
func connectionsOf(d detail) ([]tableRow, []string, error) {
	var counter stateCounter
	if d.ip.IsValid() {
		err := dumpFlows(func(f *flowInfo) {
			if slices.Contains(f.ips[:], d.ip) {
				counter.add(connectionLabel(f.ips[0], netip.AddrPortFrom(f.ips[1], f.port), f.proto), 0, f.stateName())
			}
		})
		if err != nil {
			return nil, nil, fmt.Errorf("read conntrack table: %w", err)
		}
	} else {
		sockets, err := readSockets()
		if err != nil {
			return nil, nil, err
		}
		for _, s := range sockets {
			if s.pid != d.pid {
				continue
			}
			from, to := s.local, s.remote
			if s.incoming {
				from, to = to, from
			}
			counter.add(connectionLabel(from.Addr(), to, s.proto), 0, s.state)
		}
	}
	rows, states := counter.result()
	return rows, states, nil
}

func connectionLabel(from netip.Addr, to netip.AddrPort, proto uint8) string {
	name := map[uint8]string{1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}[proto]
	if name == "" {
		name = fmt.Sprintf("protocol %d", proto)
	}
	if to.Port() == 0 {
		return fmt.Sprintf("%s → %s %s", from, to.Addr(), name)
	}
	return fmt.Sprintf("%s → %s/%s", from, to, name)
}

// filterRows keeps the rows whose IP is in the subnet that filter names, or
// else whose first column contains filter. It reuses the memory of rows.
func filterRows(rows []tableRow, filter string) []tableRow {
	text := strings.ToLower(filter)
	prefix, err := netip.ParsePrefix(filter)
	isPrefix := err == nil
	// While a subnet is being typed, its length is missing or incomplete.
	ipText, _, _ := strings.Cut(text, "/")
	return slices.DeleteFunc(rows, func(r tableRow) bool {
		switch {
		case r.name != "":
			return !strings.Contains(strings.ToLower(r.name), text)
		case isPrefix:
			return !prefix.Contains(r.ip)
		default:
			return !strings.Contains(r.ip.String(), ipText)
		}
	})
}
