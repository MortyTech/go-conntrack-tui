package main

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const (
	ipColumn    = "Target IP"
	totalColumn = "TOTAL"
)

// column describes a column of numbers.
type column struct {
	name   string
	value  func(*ipRow) int64
	format func(int64) string
	width  int  // at least; it grows to fit the name and the highest number
	right  bool // align to the right
	color  tcell.Color
}

// sorting is the column that the rows are sorted by. Numbers start with the
// highest and addresses with the lowest, unless reversed.
type sorting struct {
	column   string
	reversed bool
}

func formatNumber(n int64) string { return strconv.FormatInt(n, 10) }

func total(r *ipRow) int64 { return r.total }

// count returns the value of a column that shows ipRow.counts[index].
func count(index int) func(*ipRow) int64 {
	return func(r *ipRow) int64 { return r.counts[index] }
}

// tableView is the content of the table on screen: the address and then the
// columns. Cells are made only when they are drawn, so that the number of rows
// does not slow down drawing.
type tableView struct {
	tview.TableContentReadOnly
	rows    []ipRow
	columns []column
	ipWidth int
	sorting sorting
}

func newTableView(rows []ipRow, columns []column, by sorting) *tableView {
	v := &tableView{
		rows:    rows,
		columns: slices.Clone(columns),
		ipWidth: len("255.255.255.255"),
		sorting: by,
	}
	v.sort()
	for i := range rows {
		v.ipWidth = max(v.ipWidth, len(rows[i].ip.String()))
	}
	for i := range v.columns {
		c := &v.columns[i]
		// One more than the name, for the mark of the sorted column.
		c.width = max(c.width, len(c.name)+1, len(c.format(highest(rows, c.value))))
	}
	return v
}

// sort sorts the rows. Equal ones are sorted by total and then by address.
func (v *tableView) sort() {
	sign := -1
	if v.sorting.reversed {
		sign = 1
	}
	compare := func(a, b *ipRow) int { return -sign * a.ip.Compare(b.ip) }
	if i := v.sortedColumn(); i > 0 {
		value := v.columns[i-1].value
		compare = func(a, b *ipRow) int { return sign * cmp.Compare(value(a), value(b)) }
	}
	slices.SortFunc(v.rows, func(a, b ipRow) int {
		return cmp.Or(compare(&a, &b), cmp.Compare(b.total, a.total), a.ip.Compare(b.ip))
	})
}

// sortedColumn returns the position of the column that the rows are sorted by.
func (v *tableView) sortedColumn() int { return max(0, slices.Index(v.names(), v.sorting.column)) }

// names returns the names of all columns.
func (v *tableView) names() []string {
	names := []string{ipColumn}
	for _, c := range v.columns {
		names = append(names, c.name)
	}
	return names
}

// scrollTo returns how many columns after the first have to be skipped to see
// the given one in a table of the given width.
func (v *tableView) scrollTo(col, width int) int {
	if col == 0 {
		return 0
	}
	// Every column has a border on its right, and the first also on its left.
	used := v.ipWidth + 2
	for _, c := range v.columns[:col] {
		used += c.width + 1
	}
	skip := 0
	for skip < col-1 && used > width {
		used -= v.columns[skip].width + 1
		skip++
	}
	return skip
}

func highest(rows []ipRow, value func(*ipRow) int64) int64 {
	var n int64
	for i := range rows {
		n = max(n, value(&rows[i]))
	}
	return n
}

// newConnectionView shows the number of connections in each state that is in
// use, and in the one that the rows are sorted by.
func newConnectionView(rows []ipRow, states []string, by sorting) *tableView {
	var columns []column
	for i, name := range states {
		if name == by.column || highest(rows, count(i)) > 0 {
			columns = append(columns, column{name: name, value: count(i)})
		}
	}
	if by.column != ipColumn && by.column != totalColumn && !slices.Contains(states, by.column) {
		columns = append(columns, column{name: by.column, value: func(*ipRow) int64 { return 0 }})
	}
	slices.SortFunc(columns, func(a, b column) int { return cmp.Compare(a.name, b.name) })
	for i := range columns {
		columns[i].format, columns[i].color = formatNumber, tcell.ColorGreen
	}
	columns = append(columns, column{name: totalColumn, value: total, format: formatNumber, color: tcell.ColorAqua})
	return newTableView(rows, columns, by)
}

// newTrafficView shows the rates from trafficMeter.sample.
func newTrafficView(rows []ipRow, by sorting) *tableView {
	return newTableView(rows, trafficColumns, by)
}

func (v *tableView) GetRowCount() int    { return len(v.rows) + 1 }
func (v *tableView) GetColumnCount() int { return len(v.columns) + 1 }

func (v *tableView) GetCell(row, col int) *tview.TableCell {
	if row < 0 || row > len(v.rows) || col < 0 || col > len(v.columns) {
		return nil
	}
	c := column{name: ipColumn, width: v.ipWidth, color: tcell.ColorWhite}
	if col > 0 {
		c = v.columns[col-1]
	}

	var text string
	color := c.color
	switch {
	case row == 0:
		text = c.name
		if col == v.sortedColumn() {
			text += v.sortMark()
		}
		if c.name != totalColumn {
			color = tcell.ColorYellow
		}
	case col == 0:
		text = v.rows[row-1].ip.String()
	default:
		text = c.format(c.value(&v.rows[row-1]))
	}

	// Equal widths keep the columns from moving while scrolling.
	padding := strings.Repeat(" ", max(0, c.width-utf8.RuneCountInString(text)))
	if c.right {
		text = padding + text
	} else {
		text += padding
	}
	return tview.NewTableCell(text).SetTextColor(color).SetSelectable(row > 0)
}

// sortMark points down when the highest value is first.
func (v *tableView) sortMark() string {
	if (v.sortedColumn() == 0) != v.sorting.reversed {
		return "▲"
	}
	return "▼"
}
