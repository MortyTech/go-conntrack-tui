package main

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type column struct {
	name   string
	index  int // in ipRow.counts
	width  int // at least; it grows to fit the name and the highest number
	format func(int64) string
	right  bool // align to the right
}

func formatNumber(n int64) string { return strconv.FormatInt(n, 10) }

// tableView is the content of the table on screen. Cells are made only when
// they are drawn, so that the number of rows does not slow down drawing.
type tableView struct {
	tview.TableContentReadOnly
	rows    []ipRow
	columns []column
	ipWidth int
	total   column
}

// newTableView shows the given columns of rows, sorted by total.
func newTableView(rows []ipRow, columns []column, formatTotal func(int64) string) *tableView {
	slices.SortFunc(rows, func(a, b ipRow) int {
		if c := cmp.Compare(b.total, a.total); c != 0 {
			return c
		}
		return a.ip.Compare(b.ip)
	})

	v := &tableView{
		rows:    rows,
		columns: slices.Clone(columns),
		ipWidth: len("255.255.255.255"),
		total:   column{name: "TOTAL", format: formatTotal},
	}
	for _, row := range rows {
		v.ipWidth = max(v.ipWidth, len(row.ip.String()))
	}
	for i := range v.columns {
		c := &v.columns[i]
		c.width = max(c.width, len(c.name), len(c.format(highest(rows, c.index))))
	}
	if len(rows) > 0 {
		v.total.width = max(len(v.total.name), len(formatTotal(rows[0].total)))
	}
	return v
}

func highest(rows []ipRow, index int) int64 {
	var n int64
	for _, row := range rows {
		n = max(n, row.counts[index])
	}
	return n
}

// newConnectionView shows the number of connections in each state that is in
// use.
func newConnectionView(rows []ipRow, states []string) *tableView {
	var columns []column
	for i, name := range states {
		if highest(rows, i) > 0 {
			columns = append(columns, column{name: name, index: i, format: formatNumber})
		}
	}
	slices.SortFunc(columns, func(a, b column) int { return cmp.Compare(a.name, b.name) })
	return newTableView(rows, columns, formatNumber)
}

// newTrafficView shows the rates from trafficMeter.sample.
func newTrafficView(rows []ipRow) *tableView {
	v := newTableView(rows, trafficColumns, formatBits)
	v.total.width, v.total.right = bitsWidth, true
	return v
}

func (v *tableView) GetRowCount() int    { return len(v.rows) + 1 }
func (v *tableView) GetColumnCount() int { return len(v.columns) + 2 }

func (v *tableView) GetCell(row, col int) *tview.TableCell {
	if row < 0 || row > len(v.rows) || col < 0 || col > len(v.columns)+1 {
		return nil
	}
	header := row == 0
	text, width, right, color := "", 0, false, tcell.ColorYellow
	switch {
	case col == 0:
		text, width = "Target IP", v.ipWidth
		if !header {
			text, color = v.rows[row-1].ip.String(), tcell.ColorWhite
		}
	case col <= len(v.columns):
		c := v.columns[col-1]
		text, width, right = c.name, c.width, c.right
		if !header {
			text, color = c.format(v.rows[row-1].counts[c.index]), tcell.ColorGreen
		}
	default:
		text, width, right, color = v.total.name, v.total.width, v.total.right, tcell.ColorAqua
		if !header {
			text = v.total.format(v.rows[row-1].total)
		}
	}
	// Equal widths keep the columns from moving while scrolling.
	padding := strings.Repeat(" ", max(0, width-len(text)))
	if right {
		text = padding + text
	} else {
		text += padding
	}
	return tview.NewTableCell(text).SetTextColor(color).SetSelectable(!header)
}
