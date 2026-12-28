package main

import (
	"strings"
	"testing"
)

const header = "goos: linux\n,old,,new,,,\n"

func table(unit string, rows ...string) string {
	return "," + unit + ",CI," + unit + ",CI,vs base,P\n" + strings.Join(rows, "\n") + "\n\n"
}

func TestCheck(t *testing.T) {
	for name, c := range map[string]struct {
		time, allocs, bytes string
		bad                 int
	}{
		"same":           {"A,1,0%,1,0%,~,p=1", "A,3,0%,3,0%,~,p=1", "A,16,0%,16,0%,~,p=1", 0},
		"slower":         {"A,1,0%,1.3,0%,+29.90%,p=0.002", "A,3,0%,3,0%,~,p=1", "", 1},
		"within limit":   {"A,1,0%,1.05,0%,+5.00%,p=0.002", "A,3,0%,3,0%,~,p=1", "", 0},
		"noise":          {"A,1,9%,1.3,9%,~,p=0.2", "A,3,0%,3,0%,~,p=1", "", 0},
		"faster":         {"A,2,0%,1,0%,-50.00%,p=0.002", "A,5,0%,3,0%,-40.00%,p=0.002", "", 0},
		"new alloc":      {"A,1,0%,1,0%,~,p=1", "A,0,0%,1,0%,?,p=0.002", "", 1},
		"alloc jitter":   {"A,1,0%,1,0%,~,p=1", "A,100,0%,102,0%,+2.00%,p=0.002", "", 0},
		"bytes":          {"A,1,0%,1,0%,~,p=1", "A,3,0%,3,0%,~,p=1", "A,100,0%,400,0%,+300.00%,p=0.002", 1},
		"only in one":    {"A,1,0%,1,0%,~,p=1\nB,,,5,∞", "A,3,0%,3,0%,~,p=1", "", 0},
		"geomean ignore": {"A,1,0%,1,0%,~,p=1\ngeomean,1,,9,,+800.00%,", "A,3,0%,3,0%,~,p=1", "", 0},
	} {
		in := header + table("sec/op", c.time) + table("allocs/op", c.allocs) + table("B/op", c.bytes)
		bad, err := check(strings.NewReader(in), 10)
		if err != nil || len(bad) != c.bad {
			t.Errorf("%s: %v, %v", name, bad, err)
		}
	}
	for _, in := range []string{"", "garbage\n", header + table("sec/op", "A,1,0%,1,0%,~,p=1")} {
		if _, err := check(strings.NewReader(in), 10); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
