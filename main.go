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
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/ti-mo/conntrack"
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
		SetSelectable(true, false).
		SetEvaluateAllRows(true)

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
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			matrix, activeStates := mon.flows.counts()
			title := baseTitle
			if status := mon.status(); status != "" {
				title += "- " + status + " "
			}

			var sortedIPs []string
			for ip := range matrix {
				sortedIPs = append(sortedIPs, ip)
			}

			sort.Slice(sortedIPs, func(i, j int) bool {
				totalI := matrix[sortedIPs[i]]["TOTAL"]
				totalJ := matrix[sortedIPs[j]]["TOTAL"]
				if totalI != totalJ {
					return totalI > totalJ
				}
				return sortedIPs[i] < sortedIPs[j]
			})

			app.QueueUpdateDraw(func() {
				selectedRow, selectedCol := table.GetSelection()
				table.Clear()
				table.SetTitle(title)

				// Headers Row
				table.SetCell(0, 0, tview.NewTableCell("Target IP").SetTextColor(tcell.ColorYellow).SetSelectable(false))
				colIndex := 1
				for _, state := range activeStates {
					table.SetCell(0, colIndex, tview.NewTableCell(state).SetTextColor(tcell.ColorYellow).SetSelectable(false))
					colIndex++
				}
				table.SetCell(0, colIndex, tview.NewTableCell("TOTAL").SetTextColor(tcell.ColorAqua).SetSelectable(false))

				// Data Rows
				for rowIndex, ip := range sortedIPs {
					displayRow := rowIndex + 1
					stats := matrix[ip]

					// Target IP - Clean White Text
					table.SetCell(displayRow, 0, tview.NewTableCell(ip).SetTextColor(tcell.ColorWhite))

					// Metrics Columns - Vibrant Green Text
					cIdx := 1
					for _, state := range activeStates {
						val := stats[state]
						table.SetCell(displayRow, cIdx, tview.NewTableCell(fmt.Sprintf("%d", val)).SetTextColor(tcell.ColorGreen))
						cIdx++
					}

					// Total Column - High-readability Cyan Text
					table.SetCell(displayRow, cIdx, tview.NewTableCell(fmt.Sprintf("%d", stats["TOTAL"])).SetTextColor(tcell.ColorAqua))
				}

				if selectedRow >= table.GetRowCount() {
					selectedRow = table.GetRowCount() - 1
				}
				if selectedRow < 1 && table.GetRowCount() > 1 {
					selectedRow = 1
				}
				table.Select(selectedRow, selectedCol)
			})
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

func (tm *TargetMatcher) getMatchedIPs(flow conntrack.Flow) []netip.Addr {
	endpoints := []netip.Addr{
		flow.TupleOrig.IP.SourceAddress, flow.TupleOrig.IP.DestinationAddress,
		flow.TupleReply.IP.SourceAddress, flow.TupleReply.IP.DestinationAddress,
	}
	seen := make(map[netip.Addr]bool)
	var matches []netip.Addr

	for _, ep := range endpoints {
		if !ep.IsValid() || seen[ep] {
			continue
		}
		for _, targetIP := range tm.ips {
			if ep == targetIP {
				seen[ep] = true
				matches = append(matches, ep)
				break
			}
		}
		if !seen[ep] {
			for _, subnet := range tm.subnets {
				if subnet.Contains(ep) {
					seen[ep] = true
					matches = append(matches, ep)
					break
				}
			}
		}
	}
	return matches
}

func getFlowStateName(flow conntrack.Flow) string {
	if flow.ProtoInfo.TCP != nil {
		if name, ok := tcpStates[flow.ProtoInfo.TCP.State]; ok {
			return name
		}
		return "TCP_UNKNOWN"
	}
	switch flow.TupleOrig.Proto.Protocol {
	case 17:
		return "UDP"
	case 1:
		return "ICMP"
	default:
		return fmt.Sprintf("PROTO_%d", flow.TupleOrig.Proto.Protocol)
	}
}
