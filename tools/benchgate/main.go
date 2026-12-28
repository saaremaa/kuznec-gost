// Команда benchgate читает вывод "benchstat -format csv old.txt new.txt" и
// завершается с кодом 1, если есть регрессия:
//
//   - sec/op: рост статистически значим по benchstat и больше -max-slowdown;
//   - allocs/op: рост хотя бы на одно выделение и больше чем на 5%;
//   - B/op: рост больше чем на 10% и больше чем на 64 байта.
//
// Код 2 - вывод не разобран или сравнивать нечего.
package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func main() {
	limit := flag.Float64("max-slowdown", 10, "допустимое замедление, %")
	flag.Parse()
	bad, err := check(os.Stdin, *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchgate:", err)
		os.Exit(2)
	}
	for _, line := range bad {
		fmt.Println("РЕГРЕССИЯ:", line)
	}
	if len(bad) > 0 {
		os.Exit(1)
	}
	fmt.Println("benchgate: регрессий нет")
}

// check возвращает список регрессий.
func check(r io.Reader, limit float64) (bad []string, err error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	unit := ""
	compared := map[string]int{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		// Заголовок таблицы: ,sec/op,CI,sec/op,CI,vs base,P
		if len(rec) >= 6 && rec[0] == "" && rec[5] == "vs base" {
			unit = rec[1]
			continue
		}
		// Строки без базового или нового значения сравнить не с чем.
		if unit == "" || len(rec) < 6 || rec[0] == "" || rec[0] == "geomean" ||
			rec[1] == "" || rec[3] == "" {
			continue
		}
		before, err1 := strconv.ParseFloat(rec[1], 64)
		after, err2 := strconv.ParseFloat(rec[3], 64)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("%s %s: не число", rec[0], unit)
		}
		compared[unit]++
		report := func() {
			bad = append(bad, fmt.Sprintf("%s: %s %.4g -> %.4g", rec[0], unit, before, after))
		}
		switch unit {
		case "sec/op":
			delta := rec[5]
			if delta == "~" { // разница не значима
				continue
			}
			p, err := strconv.ParseFloat(strings.TrimSuffix(delta, "%"), 64)
			if err != nil {
				return nil, fmt.Errorf("%s: непонятная разница %q", rec[0], delta)
			}
			if p > limit {
				report()
			}
		case "allocs/op":
			if after-before >= 1 && after > before*1.05 {
				report()
			}
		case "B/op":
			if after-before > 64 && after > before*1.10 {
				report()
			}
		}
	}
	if compared["sec/op"] == 0 || compared["allocs/op"] == 0 {
		return nil, errors.New("нет общих бенчмарков с sec/op и allocs/op")
	}
	return bad, nil
}
