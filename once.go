package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"time"
)

// printOnce writes one table as plain text, with at most top rows.
func printOnce(w io.Writer, mon *monitor, m mode, top int) error {
	opts := newOptions(m)
	src := &source{mon: mon}
	defer src.close()

	if m == (mode{}) {
		if _, err := mon.reload(&session{}); err != nil {
			return err
		}
	}
	view, title, err := src.load(opts)
	if m.traffic && err == nil {
		time.Sleep(time.Second)
		view, title, err = src.load(opts)
	}
	if err != nil {
		return err
	}
	title = strings.NewReplacer("[red]", "", "[-]", "").Replace(title)

	out := bufio.NewWriter(w)
	fmt.Fprintf(out, "%s %s\n", time.Now().Format(time.RFC3339), strings.TrimSpace(title))
	for row := range min(top, len(view.rows)) + 1 {
		var cells []string
		for col := range view.GetColumnCount() {
			text, _ := view.cell(row, col)
			cells = append(cells, text)
		}
		fmt.Fprintln(out, strings.TrimRight(strings.Join(cells, "  "), " "))
	}
	if more := len(view.rows) - top; more > 0 {
		fmt.Fprintf(out, "... and %d more\n", more)
	}
	return out.Flush()
}
