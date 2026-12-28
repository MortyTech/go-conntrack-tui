package main

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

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
	shown      options
	view       *tableView
	labelWidth int
}

func newUI(mon *monitor, m mode) *ui {
	u := &ui{
		app:     tview.NewApplication(),
		mon:     mon,
		refresh: make(chan struct{}, 1),
		options: newOptions(m),
	}

	u.table = tview.NewTable().
		SetBorders(true).
		SetFixed(1, 1).
		SetSelectable(true, false)
	// Low-contrast selection block prevents text elements from shifting to unreadable black counters
	u.table.SetSelectedStyle(tcell.StyleDefault.
		Background(tcell.ColorDarkSlateGray).
		Foreground(tcell.ColorWhite))
	u.table.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	u.table.SetInputCapture(u.tableKey)

	u.input = tview.NewInputField().
		SetLabel("Filter: ").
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
	case event.Rune() == '/' && u.currentOptions().detail.open:
		// The filter is for the lists.
	case event.Rune() == '/':
		u.layout.ResizeItem(u.input, 1, 0)
		u.app.SetFocus(u.input)
	case event.Rune() == 't' || event.Rune() == 'T':
		u.change(func(o *options) {
			o.mode.traffic, o.detail = !o.mode.traffic, detail{}
		})
	case event.Rune() == 'p' || event.Rune() == 'P':
		u.input.SetText("") // a filter for IPs does not fit processes
		u.change(func(o *options) {
			o.mode.processes, o.detail = !o.mode.processes, detail{}
		})
	case event.Key() == tcell.KeyEnter:
		u.openDetail()
	case event.Key() == tcell.KeyEscape && u.currentOptions().detail.open:
		u.change(func(o *options) { o.detail = detail{} })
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

// openDetail shows the connections of the selected IP or process.
func (u *ui) openDetail() {
	row, _ := u.table.GetSelection()
	if u.view == nil || u.shown.detail.open || row < 1 || row > len(u.view.rows) {
		return
	}
	r := &u.view.rows[row-1]
	u.change(func(o *options) { o.detail = detail{open: true, ip: r.ip, pid: r.pid, name: r.label()} })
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
	src := &source{mon: u.mon}
	defer src.close()
	var last mode
	for {
		start := time.Now()
		opts := u.currentOptions()
		if opts.mode != last && src.opening(opts) {
			u.app.QueueUpdateDraw(func() { u.table.SetTitle(" Starting to measure traffic... ") })
		}
		last = opts.mode
		view, title, _ := src.load(opts)
		u.app.QueueUpdateDraw(func() { u.show(view, title, opts) })

		// Refresh every second, or less often when preparing the view takes
		// long, for example because there are very many IPs.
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
	// The first column only grows, so that the table does not move whenever a
	// long address comes or goes.
	if opts.mode != u.shown.mode || opts.detail != u.shown.detail {
		u.labelWidth = 0
	}
	u.labelWidth = max(u.labelWidth, view.labelWidth)
	view.labelWidth = u.labelWidth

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
