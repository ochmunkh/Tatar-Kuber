package canonical

import (
	"encoding/json"
	"os"
	"sort"
	"testing"
)

// unmappedBaselinePath lists the scanner rules that are deliberately NOT mapped to
// a canonical control, with the reason for each.
//
// Why it exists: a scanner that renames or renumbers a rule makes the old mapping
// stop matching, and the finding then falls out of the report. Until this file
// existed the unmapped rules were only printed, so detection could shrink without
// any build going red. Now any rule that is neither mapped nor listed here fails
// the build (see internal/orchestrator/unmapped_baseline_test.go and
// scripts/check-unmapped.py, which the daily workflows run on live scanner output).
const unmappedBaselinePath = "../../schema/unmapped-baseline.json"

// LoadUnmappedBaseline reads scanner -> rule ID -> reason.
func loadUnmappedBaseline(t testing.TB, path string) map[string]map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s unreadable: %v", path, err)
	}
	var m map[string]map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s is not scanner -> rule -> reason JSON: %v", path, err)
	}
	return m
}

// TestUnmappedBaselineIsClean keeps the baseline honest in both directions: a rule
// that is now mapped must leave the list (otherwise the list slowly turns into a
// place where mapped rules hide), every entry needs a reason, and every scanner
// key must be one the registry knows.
func TestUnmappedBaselineIsClean(t *testing.T) {
	reg, err := Load("../../schema/canonical-controls.yaml")
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	base := loadUnmappedBaseline(t, unmappedBaselinePath)

	known := map[string]bool{"trivy": true, "kubescape": true, "checkov": true, "popeye": true}
	var scanners []string
	for s := range base {
		scanners = append(scanners, s)
	}
	sort.Strings(scanners)
	for _, s := range scanners {
		if !known[s] {
			t.Errorf("baseline names scanner %q, which is not one of trivy, kubescape, checkov, popeye", s)
		}
		for rule, why := range base[s] {
			if why == "" {
				t.Errorf("baseline %s %s has no reason", s, rule)
			}
			if _, mapped := reg.Resolve(s, rule); mapped {
				t.Errorf("baseline %s %s is now mapped to a canonical control: remove it from %s",
					s, rule, unmappedBaselinePath)
			}
		}
	}
}
