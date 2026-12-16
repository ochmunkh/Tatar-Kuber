package orchestrator

import (
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/ochmunkh/tatar-kuber/internal/canonical"
	"github.com/ochmunkh/tatar-kuber/internal/scanner"
	"github.com/ochmunkh/tatar-kuber/internal/scanner/checkov"
	"github.com/ochmunkh/tatar-kuber/internal/scanner/kubescape"
	"github.com/ochmunkh/tatar-kuber/internal/scanner/popeye"
	"github.com/ochmunkh/tatar-kuber/internal/scanner/trivy"
)

// A scanner rule that is neither mapped to a canonical control nor listed in
// schema/unmapped-baseline.json fails the build.
//
// Why: when a scanner renames or renumbers a rule the old mapping stops matching
// and the finding silently leaves the report. The unmapped list used to be only
// printed, so detection could shrink while every build stayed green. This test
// runs the real scanner output committed to the repository through the pipeline;
// scripts/check-unmapped.py does the same on the live output of the daily
// workflows, which is where an upstream rename actually shows up.
func TestCommittedScannerOutputHasNoUnexpectedUnmappedRules(t *testing.T) {
	reg, err := canonical.Load("../../schema/canonical-controls.yaml")
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	raw, err := os.ReadFile("../../schema/unmapped-baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]map[string]string
	if err := json.Unmarshal(raw, &base); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	corpus := []struct{ scanner, path string }{
		{"trivy", "../../examples/demo/trivy.json"},
		{"kubescape", "../../examples/demo/kubescape.json"},
		{"checkov", "../../examples/demo/checkov.json"},
		{"popeye", "../../examples/demo/popeye.json"},
		{"checkov", "../../testdata/lab/checkov.json"},
	}
	seen := 0 // unmapped rules observed: proves the test can see any at all
	for _, c := range corpus {
		data, err := os.ReadFile(c.path)
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		rs := reg.NewResolver()
		p := New(reg, trivy.New(rs), kubescape.New(rs), checkov.New(rs), popeye.New(rs)).WithResolver(rs)
		res, err := p.Process([]scanner.RawResult{{Scanner: c.scanner, Data: data}},
			Meta{ClusterName: "unmapped-baseline", ScanMode: "offline", Lang: "en"})
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		for _, r := range res.Metadata.ScannerRuns {
			var fresh []string
			for _, rule := range r.UnmappedRules {
				seen++
				if _, ok := base[r.Scanner][rule]; !ok {
					fresh = append(fresh, rule)
				}
			}
			sort.Strings(fresh)
			if len(fresh) > 0 {
				t.Errorf("%s (%s): rules with no canonical control and no entry in schema/unmapped-baseline.json: %v\n"+
					"  map them in schema/canonical-controls.yaml, or add them to the baseline WITH a reason",
					c.path, r.Scanner, fresh)
			}
		}
	}
	if seen == 0 {
		t.Fatal("the corpus produced no unmapped rule at all: the pipeline is not reporting them " +
			"(is WithResolver missing?), so this test would pass whatever the scanners do")
	}
}
