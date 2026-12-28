package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const (
	connectionTitle = " Real-Time Network Conntrack Monitor "
	trafficTitle    = " Real-Time Network Traffic Monitor "
)

// options are what the user chose with the keyboard.
type options struct {
	filter  string
	traffic bool // show traffic instead of connections

	// Each view keeps its own sorting.
	connectionSorting, trafficSorting sorting
}

// sorting returns the sorting of the view that is shown.
func (o *options) sorting() *sorting {
	if o.traffic {
		return &o.trafficSorting
	}
	return &o.connectionSorting
}

type ui struct {
	app    *tview.Application
	layout *tview.Flex
	table  *tview.Table
	input  *tview.InputField
	mon    *monitor

	refresh chan struct{} // asks for an update before the next one is due

	mu      sync.Mutex
	options options

	// What the table shows; used only while drawing.
	shown   options
	view    *tableView
	ipWidth int
}

func newUI(mon *monitor) *ui {
	u := &ui{
		app:     tview.NewApplication(),
		mon:     mon,
		refresh: make(chan struct{}, 1),
		options: options{
			connectionSorting: sorting{column: totalColumn},
			trafficSorting:    sorting{column: totalColumn},
		},
	}

	u.table = tview.NewTable().
		SetBorders(true).
		SetFixed(1, 1).
		SetSelectable(true, false)
	// Low-contrast selection block prevents text elements from shifting to unreadable black counters
	u.table.SetSelectedStyle(tcell.StyleDefault.
		Background(tcell.ColorDarkSlateGray).
		Foreground(tcell.ColorWhite))
	u.table.SetBorder(true).SetTitle(connectionTitle).SetTitleAlign(tview.AlignLeft)
	u.table.SetInputCapture(u.tableKey)

	u.input = tview.NewInputField().
		SetLabel("Filter by IP or subnet: ").
		SetFieldBackgroundColor(tcell.ColorDarkSlateGray).
		SetChangedFunc(func(text string) {
			u.change(func(o *options) { o.filter = strings.TrimSpace(text) })
		}).
		SetDoneFunc(func(key tcell.Key) {
			if key == tcell.KeyEscape {
				u.input.SetText("")
			}
			u.layout.ResizeItem(u.input, 0, 0)
			u.app.SetFocus(u.table)
		})

	// The input takes a line of the screen only while it is used.
	u.layout = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(u.table, 0, 1, true).
		AddItem(u.input, 0, 0, false)
	return u
}

func (u *ui) tableKey(event *tcell.EventKey) *tcell.EventKey {
	switch {
	case event.Rune() == 'q' || event.Rune() == 'Q':
		u.app.Stop()
	case event.Rune() == '/':
		u.layout.ResizeItem(u.input, 1, 0)
		u.app.SetFocus(u.input)
	case event.Rune() == 't' || event.Rune() == 'T':
		u.change(func(o *options) { o.traffic = !o.traffic })
	case event.Rune() == 'r' || event.Rune() == 'R':
		u.change(func(o *options) { o.sorting().reversed = !o.sorting().reversed })
	case event.Key() == tcell.KeyLeft || event.Rune() == 'h':
		u.moveSorting(-1)
	case event.Key() == tcell.KeyRight || event.Rune() == 'l':
		u.moveSorting(1)
	case event.Key() == tcell.KeyEscape:
		u.input.SetText("")
	default:
		return event
	}
	return nil
}

// moveSorting sorts by the column that is the given number of columns away.
func (u *ui) moveSorting(by int) {
	if u.view == nil {
		return
	}
	names := u.view.names()
	u.change(func(o *options) {
		if i := slices.Index(names, o.sorting().column); i >= 0 && i+by >= 0 && i+by < len(names) {
			*o.sorting() = sorting{column: names[i+by]}
		}
	})
}

// change changes the options and shows the result at once.
func (u *ui) change(fn func(*options)) {
	u.mu.Lock()
	fn(&u.options)
	u.mu.Unlock()

	select {
	case u.refresh <- struct{}{}:
	default:
	}
}

func (u *ui) currentOptions() options {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.options
}

func (u *ui) run() error {
	return u.app.SetRoot(u.layout, true).Run()
}

// update keeps the table up to date until ctx is done.
func (u *ui) update(ctx context.Context) {
	var meter *trafficMeter // open only while it is shown
	for {
		start := time.Now()
		opts := u.currentOptions()
		if meter != nil && !opts.traffic {
			meter.close()
			meter = nil
		}

		var rows []ipRow
		var states []string
		title, status := connectionTitle, ""
		if opts.traffic {
			var err error
			title = trafficTitle
			if meter == nil {
				meter, err = openTrafficMeter()
				status = "measuring"
			}
			if err == nil {
				rows, err = meter.sample()
			}
			if err != nil {
				status = fmt.Sprintf("error: %v", err)
			}
			rows = slices.DeleteFunc(rows, func(r ipRow) bool { return !u.mon.matcher.contains(r.ip) })
		} else {
			status = u.mon.status()
			rows, states = u.mon.flows.snapshot()
		}
		title += fmt.Sprintf("(Sorted by %s) ", opts.sorting().column)
		if status != "" {
			title += "- " + tview.Escape(status) + " "
		}
		if opts.filter != "" {
			all := len(rows)
			rows = filterRows(rows, opts.filter)
			title += fmt.Sprintf("- filter: %s (%d of %d IPs) ", tview.Escape(opts.filter), len(rows), all)
		}

		var view *tableView
		if opts.traffic {
			view = newTrafficView(rows, *opts.sorting())
		} else {
			view = newConnectionView(rows, states, *opts.sorting())
		}
		u.app.QueueUpdateDraw(func() { u.show(view, title, opts) })

		// Refresh every second, or less often when there are so many IPs that
		// preparing the view takes long.
		select {
		case <-ctx.Done():
			return
		case <-u.refresh:
		case <-time.After(max(time.Second, 4*time.Since(start))):
		}
	}
}

func (u *ui) show(view *tableView, title string, opts options) {
	if opts != u.currentOptions() {
		return // a newer update is on its way
	}
	// The IP column only grows, so that the table does not move whenever a long
	// address comes or goes.
	if opts.traffic != u.shown.traffic {
		u.ipWidth = 0
	}
	u.ipWidth = max(u.ipWidth, view.ipWidth)
	view.ipWidth = u.ipWidth

	u.view = view

	row, _ := u.table.GetSelection()
	u.table.SetContent(view)
	u.table.SetTitle(title)
	// Moving the selection in a table without selectable rows never ends.
	u.table.SetSelectable(len(view.rows) > 0, false)
	if opts != u.shown {
		u.shown = opts
		row = 1
		u.table.ScrollToBeginning()
	}
	u.table.Select(max(1, min(row, len(view.rows))), 0)

	_, _, width, _ := u.table.GetInnerRect()
	firstRow, _ := u.table.GetOffset()
	u.table.SetOffset(firstRow, view.scrollTo(view.sortedColumn(), width))
}

// filterRows keeps the rows whose IP is in the subnet that filter names, or
// else contains filter as text. It reuses the memory of rows.
func filterRows(rows []ipRow, filter string) []ipRow {
	if prefix, err := netip.ParsePrefix(filter); err == nil {
		return slices.DeleteFunc(rows, func(r ipRow) bool { return !prefix.Contains(r.ip) })
	}
	// While a subnet is being typed, its length is missing or incomplete.
	text, _, _ := strings.Cut(strings.ToLower(filter), "/")
	return slices.DeleteFunc(rows, func(r ipRow) bool { return !strings.Contains(r.ip.String(), text) })
}
