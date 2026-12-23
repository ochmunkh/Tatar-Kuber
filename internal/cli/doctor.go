package cli

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/ochmunkh/tatar-kuber/internal/canonical"
	"github.com/ochmunkh/tatar-kuber/internal/scanner"
)

// cmdDoctor — Live Mode B-д шаардлагатай scanner binary-ууд суусан эсэхийг
// шалгаж, хувилбар болон дэмждэг горимыг харуулна.
func cmdDoctor(args []string) int {
	if _, code := setLang(args); code != 0 {
		return code
	}
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	registry := fs.String("registry", "", msg("flag.registry"))
	controls := fs.Bool("controls", false, msg("flag.doctor.controls"))
	addLangFlag(fs, "flag.lang")
	_ = fs.Parse(args)

	regPath, err := resolveRegistry(*registry)
	if err != nil {
		errln(err)
		return 3
	}
	if *controls {
		return doctorControls(regPath)
	}
	p, err := buildPipeline(regPath)
	if err != nil {
		errln(err)
		return 2
	}

	fmt.Print(msg("doctor.header"))
	fmt.Printf("  %-11s %-9s %-12s %s\n", "SCANNER", msg("doctor.col.installed"), msg("doctor.col.version"), msg("doctor.col.mode"))
	fmt.Println("  " + dash(11) + " " + dash(9) + " " + dash(12) + " " + dash(14))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	available := 0
	for _, a := range p.Adapters() {
		ok, _ := a.Available()
		status := msg("doctor.no")
		ver := "-"
		if ok {
			available++
			status = msg("doctor.yes")
			if v, err := a.Version(ctx); err == nil && v != "" {
				ver = v
			}
		}
		fmt.Printf("  %-11s %-9s %-12s %s\n", a.Name(), status, ver, modeStr(a))
	}

	fmt.Println()
	switch {
	case available == 0:
		fmt.Println(msg("doctor.none"))
		return 1
	default:
		fmt.Print(msg("doctor.ready", available))
		return 0
	}
}

func modeStr(a scanner.ScannerAdapter) string {
	local := a.Supports(scanner.ModeLocal)
	remote := a.Supports(scanner.ModeRemote)
	switch {
	case local && remote:
		return "local+remote"
	case remote:
		return "remote (live)"
	case local:
		return "local"
	default:
		return "-"
	}
}

func dash(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = '-'
	}
	return string(b)
}

// doctorControls — `doctor --controls`: the canonical controls, what each scanner can
// reach and which controls no scanner checks, read from the same registry (and the
// same arithmetic) as docs/coverage.md. It needs no scanner and no cluster, so it
// returns 0 whatever is installed: it describes the tool, not this machine.
func doctorControls(regPath string) int {
	reg, err := canonical.Load(regPath)
	if err != nil {
		errln(err)
		return 2
	}
	cov := reg.Coverage()

	fmt.Print(msg("doctor.controls.header", cov.SchemaVersion, cov.LastUpdated))
	fmt.Print(msg("doctor.controls.summary", cov.Controls, cov.Checked, cov.NotChecked, cov.Heuristic))
	fmt.Printf("  %-11s %9s %7s\n", "SCANNER", msg("doctor.controls.col.controls"), msg("doctor.controls.col.rules"))
	fmt.Println("  " + dash(11) + " " + dash(9) + " " + dash(7))
	for _, s := range cov.PerScanner {
		fmt.Printf("  %-11s %9d %7d\n", s.Scanner, s.Controls, s.Rules)
	}
	fmt.Println()
	if len(cov.Unchecked) == 0 {
		fmt.Println(msg("doctor.controls.allchecked"))
	} else {
		fmt.Println(msg("doctor.controls.unchecked"))
		for _, c := range cov.Unchecked {
			fmt.Printf("  %-15s %s\n", c.ID, c.Title.Get(uiLang))
		}
	}
	fmt.Println()
	fmt.Print(msg("doctor.controls.more"))
	return 0
}
