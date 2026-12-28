package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

var tcpStates = map[uint8]string{
	0: "NONE", 1: "SYN_SENT", 2: "SYN_RECV", 3: "ESTABLISHED",
	4: "FIN_WAIT", 5: "CLOSE_WAIT", 6: "LAST_ACK", 7: "TIME_WAIT",
	8: "CLOSE", 9: "LISTEN",
}

const baseTitle = " Real-Time Network Conntrack Monitor (Sorted by TOTAL) "

type TargetMatcher struct {
	ips     []netip.Addr
	subnets []netip.Prefix
}

func main() {
	targetsFlag := flag.String("targets", "", "Comma-separated target IPs or subnets")
	flag.Parse()

	if *targetsFlag == "" {
		log.Fatal("Error: --targets flag is required.")
	}

	matcher, err := parseTargets(*targetsFlag)
	if err != nil {
		log.Fatalf("Failed to parse targets: %v", err)
	}

	// Connect before the TUI takes over the terminal, so that startup errors
	// (usually missing privileges) are printed normally.
	mon := newMonitor(matcher)
	sess, err := mon.connect()
	if err != nil {
		log.Fatalf("Failed to start conntrack monitoring (root or CAP_NET_ADMIN is required): %v", err)
	}

	app := tview.NewApplication()
	table := tview.NewTable().
		SetBorders(true).
		SetFixed(1, 0).
		SetSelectable(true, false)

	// Low-contrast selection block prevents text elements from shifting to unreadable black counters
	table.SetSelectedStyle(tcell.StyleDefault.
		Background(tcell.ColorDarkSlateGray).
		Foreground(tcell.ColorWhite))

	table.SetBorder(true).SetTitle(baseTitle).SetTitleAlign(tview.AlignLeft)

	// Global shortcut handling to exit cleanly on 'q' or 'Q'
	app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		if event.Rune() == 'q' || event.Rune() == 'Q' {
			app.Stop()
			return nil
		}
		return event
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go runUIUpdater(ctx, app, table, mon)
	go mon.run(ctx, sess)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
		app.Stop()
	}()

	if err := app.SetRoot(table, true).Run(); err != nil {
		log.Fatalf("Error running TUI application: %v", err)
	}
}

func runUIUpdater(ctx context.Context, app *tview.Application, table *tview.Table, mon *monitor) {
	for {
		start := time.Now()
		view := newTableView(mon.flows.snapshot())
		title := baseTitle
		if status := mon.status(); status != "" {
			title += "- " + status + " "
		}
		app.QueueUpdateDraw(func() {
			row, col := table.GetSelection()
			table.SetContent(view)
			table.SetTitle(title)
			table.Select(max(1, min(row, len(view.rows))), col)
		})

		// Refresh every second, or less often when there are so many IPs that
		// preparing the view takes long.
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(time.Second, 4*time.Since(start))):
		}
	}
}

func parseTargets(input string) (TargetMatcher, error) {
	var matcher TargetMatcher
	for _, token := range strings.Split(input, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				return matcher, err
			}
			matcher.subnets = append(matcher.subnets, prefix)
		} else {
			addr, err := netip.ParseAddr(token)
			if err != nil {
				return matcher, err
			}
			matcher.ips = append(matcher.ips, addr)
		}
	}
	if len(matcher.ips) == 0 && len(matcher.subnets) == 0 {
		return matcher, errors.New("no IP address or subnet given")
	}
	return matcher, nil
}

// match returns the different addresses in ips that are targets.
func (tm *TargetMatcher) match(ips [4]netip.Addr) []netip.Addr {
	var matches []netip.Addr
	for _, ip := range ips {
		if ip.IsValid() && !slices.Contains(matches, ip) && tm.contains(ip) {
			matches = append(matches, ip)
		}
	}
	return matches
}

func (tm *TargetMatcher) contains(ip netip.Addr) bool {
	return slices.Contains(tm.ips, ip) ||
		slices.ContainsFunc(tm.subnets, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (f *flowInfo) stateName() string {
	if f.isTCP {
		if name, ok := tcpStates[f.tcpState]; ok {
			return name
		}
		return "TCP_UNKNOWN"
	}
	switch f.proto {
	case 17:
		return "UDP"
	case 1:
		return "ICMP"
	default:
		return fmt.Sprintf("PROTO_%d", f.proto)
	}
}
