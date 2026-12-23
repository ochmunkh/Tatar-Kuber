package canonical

// CoverageScanners is the scanner order every coverage view uses.
var CoverageScanners = []string{"trivy", "kubescape", "checkov", "popeye"}

// ScannerCoverage is what one scanner can reach: how many controls have at least
// one of its rules mapped, and how many rule IDs that is in total.
type ScannerCoverage struct {
	Scanner  string
	Controls int
	Rules    int
}

// Coverage summarises which controls the registry actually checks. It is the same
// arithmetic docs/coverage.md is generated from (TestCoverageMatchesDoc compares the
// two), so `doctor --controls` and the document cannot disagree.
type Coverage struct {
	SchemaVersion string
	LastUpdated   string
	Controls      int
	Checked       int // at least one scanner rule maps to the control
	NotChecked    int
	Heuristic     int
	PerScanner    []ScannerCoverage
	Unchecked     []Control // the controls no scanner checks, registry order
}

// Coverage computes the summary for the registry.
func (r *Registry) Coverage() Coverage {
	cov := Coverage{SchemaVersion: r.SchemaVersion, LastUpdated: r.LastUpdated, Controls: len(r.Controls)}
	per := make(map[string]*ScannerCoverage, len(CoverageScanners))
	for _, s := range CoverageScanners {
		per[s] = &ScannerCoverage{Scanner: s}
	}
	for _, c := range r.Controls {
		has := false
		for _, s := range CoverageScanners {
			if n := len(c.Mappings[s]); n > 0 {
				per[s].Controls++
				per[s].Rules += n
				has = true
			}
		}
		if has {
			cov.Checked++
		} else {
			cov.NotChecked++
			cov.Unchecked = append(cov.Unchecked, c)
		}
		if c.Heuristic {
			cov.Heuristic++
		}
	}
	for _, s := range CoverageScanners {
		cov.PerScanner = append(cov.PerScanner, *per[s])
	}
	return cov
}
