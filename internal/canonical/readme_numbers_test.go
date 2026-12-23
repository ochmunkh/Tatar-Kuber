package canonical

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The README makes two kinds of promise a reader acts on: "install this exact
// thing" and "these are the numbers". Both go stale silently, so both are tied to
// the files they describe and a disagreement fails the build.

// section returns the text of a "## heading" up to the next "## " heading.
func section(t *testing.T, doc, heading string) string {
	t.Helper()
	i := strings.Index(doc, "\n## "+heading+"\n")
	if i < 0 {
		t.Fatalf("section %q not found", heading)
	}
	rest := doc[i+1:]
	if j := strings.Index(rest[3:], "\n## "); j >= 0 {
		return rest[:j+3]
	}
	return rest
}

// TestREADMEInstallIsPinned — the install block names the current release for the
// installer, the binary, the image and the Go module, quotes the SHA-256 of
// install.sh, and no longer points at anything that moves (:latest, @latest, master).
//
// install.sh is hashed with line endings normalised: .gitattributes forces LF, but a
// checkout with autocrlf must not make a correct README look wrong.
func TestREADMEInstallIsPinned(t *testing.T) {
	latest := latestRelease(t)
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.ReplaceAll(string(raw), "\r\n", "\n")))
	hash := hex.EncodeToString(sum[:])

	for _, file := range []string{readmePath, readmeMNPath} {
		doc := readDoc(t, file)
		heading := "Install"
		if file == readmeMNPath {
			heading = "Суулгах"
		}
		install := section(t, doc, heading)

		for _, want := range []string{
			"Tatar-Kuber/v" + latest + "/install.sh",
			hash + "  install.sh",
			"VERSION=v" + latest + " sh install.sh",
			"ghcr.io/ochmunkh/tatar-kuber:" + latest,
			"cmd/tatar-kuber@v" + latest,
			"Windows",
		} {
			if !strings.Contains(install, want) {
				t.Errorf("%s: install section lacks %q\n"+
					"  release v%s; install.sh sha256 %s\n"+
					"  After a release, or after editing install.sh, update both READMEs.",
					file, want, latest, hash)
			}
		}
		for _, moving := range []string{"tatar-kuber:latest", "cmd/tatar-kuber@latest", "/master/install.sh"} {
			if strings.Contains(install, moving) {
				t.Errorf("%s: install section points at a moving target %q — pin a version", file, moving)
			}
		}
	}
}

type goldenDemo struct {
	Summary struct {
		Counts        map[string]int `json:"counts"`
		RiskScore     int            `json:"risk_score"`
		RiskBand      string         `json:"risk_band"`
		TotalFindings int            `json:"total_findings"`
	} `json:"summary"`
	Metadata struct {
		ScannerRuns []struct {
			Findings int `json:"findings"`
		} `json:"scanner_runs"`
	} `json:"metadata"`
	Findings []struct {
		Control string   `json:"canonical_control"`
		FoundBy []string `json:"found_by"`
	} `json:"findings"`
}

// TestREADMENumbersMatchTheirSources — the "Numbers" table is generated from
// docs/coverage.md (itself checked against the registry by TestCoverageDoc) and from
// testdata/golden/demo.json (checked against a real run by the golden test). A number
// written by hand and never compared is how a README starts to lie.
func TestREADMENumbersMatchTheirSources(t *testing.T) {
	cov := readDoc(t, "../../docs/coverage.md")
	atoi := func(s string) int { n, _ := strconv.Atoi(s); return n }
	one := func(re string) int {
		m := regexp.MustCompile(re).FindStringSubmatch(cov)
		if m == nil {
			t.Fatalf("docs/coverage.md: %s not found — the generated format changed", re)
		}
		return atoi(m[1])
	}
	controls := one(`\| Controls in the registry \| \*\*(\d+)\*\* \|`)
	checked := one(`\| Checked by at least one scanner \| \*\*(\d+)\*\* \|`)
	unchecked := one(`\| \*\*Not checked\*\* \(no rule mapped\) \| \*\*(\d+)\*\* \|`)
	rules := map[string]int{}
	for _, m := range regexp.MustCompile(`(?m)^\| (trivy|kubescape|checkov|popeye) \| \d+ \| (\d+) \|$`).FindAllStringSubmatch(cov, -1) {
		rules[m[1]] = atoi(m[2])
	}
	if len(rules) != 4 {
		t.Fatalf("docs/coverage.md: want 4 scanner rows, got %v", rules)
	}
	var ids []string
	if i := strings.Index(cov, "## Not checked"); i >= 0 {
		for _, m := range regexp.MustCompile(`(?m)^- \*\*(TATAR-[A-Z]+-\d+)\*\*`).FindAllStringSubmatch(cov[i:], -1) {
			ids = append(ids, m[1])
		}
	}
	if len(ids) != 1 || unchecked != 1 {
		t.Fatalf("the README names exactly one unchecked control; the registry now has %d (%v) — rewrite the row and this test", unchecked, ids)
	}

	raw, err := os.ReadFile("../../testdata/golden/demo.json")
	if err != nil {
		t.Fatal(err)
	}
	var g goldenDemo
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	reported := 0
	for _, r := range g.Metadata.ScannerRuns {
		reported += r.Findings
	}
	reached := map[string]bool{}
	by := map[int]int{}
	for _, f := range g.Findings {
		reached[f.Control] = true
		by[len(f.FoundBy)]++
	}
	c := g.Summary.Counts

	rows := map[string][]string{
		readmePath: {
			fmt.Sprintf("| Canonical controls | **%d** — **%d** checked by at least one scanner, **%d** not checked (`%s`) |", controls, checked, unchecked, ids[0]),
			fmt.Sprintf("| Scanner rules mapped to a control | Trivy **%d** · Kubescape **%d** · Checkov **%d** · Popeye **%d** |", rules["trivy"], rules["kubescape"], rules["checkov"], rules["popeye"]),
			fmt.Sprintf("| Demo corpus: findings the scanners reported → findings in the report | **%d → %d**, after merging duplicates and rolling Pods up to their controller |", reported, g.Summary.TotalFindings),
			fmt.Sprintf("| Demo corpus: controls reached | **%d** of %d |", len(reached), controls),
			fmt.Sprintf("| Demo corpus: findings seen by more than one scanner | **%d** (%d by two, %d by three) |", by[2]+by[3], by[2], by[3]),
			fmt.Sprintf("| Demo corpus: risk | **%d** / 100, band **%s** — %d CRITICAL · %d HIGH · %d MEDIUM · %d LOW · %d INFO |", g.Summary.RiskScore, g.Summary.RiskBand, c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"], c["INFO"]),
		},
		readmeMNPath: {
			fmt.Sprintf("| Canonical control | **%d** — **%d** нь дор хаяж нэг scanner-аар шалгагддаг, **%d** нь шалгагддаггүй (`%s`) |", controls, checked, unchecked, ids[0]),
			fmt.Sprintf("| Control-д зураглагдсан scanner rule | Trivy **%d** · Kubescape **%d** · Checkov **%d** · Popeye **%d** |", rules["trivy"], rules["kubescape"], rules["checkov"], rules["popeye"]),
			fmt.Sprintf("| Demo өгөгдөл: scanner-ийн мэдээлсэн finding → тайлан дахь finding | **%d → %d**, давхардлыг нэгтгэж, Pod-ыг controller руу нь нэгтгэсний дараа |", reported, g.Summary.TotalFindings),
			fmt.Sprintf("| Demo өгөгдөл: хүрсэн control | %d-аас **%d** |", controls, len(reached)),
			fmt.Sprintf("| Demo өгөгдөл: нэгээс олон scanner-ийн олсон finding | **%d** (%d нь хоёроор, %d нь гураваар) |", by[2]+by[3], by[2], by[3]),
			fmt.Sprintf("| Demo өгөгдөл: эрсдэл | 100-аас **%d**, түвшин **%s** — %d CRITICAL · %d HIGH · %d MEDIUM · %d LOW · %d INFO |", g.Summary.RiskScore, g.Summary.RiskBand, c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"], c["INFO"]),
		},
	}
	for file, want := range rows {
		doc := readDoc(t, file)
		for _, row := range want {
			if !strings.Contains(doc, row) {
				t.Errorf("%s: the Numbers table does not contain this row (source changed? update the README):\n  %s", file, row)
			}
		}
	}
}
