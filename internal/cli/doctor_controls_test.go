package cli

import (
	"strings"
	"testing"
)

// `doctor --controls` describes the registry, not the machine: it must work with no
// scanner installed, exit 0, show the numbers docs/coverage.md shows, and name the
// control no scanner checks, in either language.
func TestCLI_DoctorControls(t *testing.T) {
	reg := "../../schema/canonical-controls.yaml"

	var code int
	out := captureStdout(t, func() { code = cmdDoctor([]string{"--controls", "--registry", reg, "--lang", "en"}) })
	if code != 0 {
		t.Fatalf("doctor --controls exit=%d, want 0", code)
	}
	for _, want := range []string{"control coverage", "controls: 33", "not checked: 1", "trivy", "kubescape", "checkov", "popeye", "TATAR-NET-004", "docs/coverage.md"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "SCANNER     INSTALLED") || strings.Contains(out, "scanners ready") {
		t.Errorf("--controls must not run the scanner check:\n%s", out)
	}

	out = captureStdout(t, func() { code = cmdDoctor([]string{"--controls", "--registry", reg, "--lang", "mn"}) })
	if code != 0 || !strings.Contains(out, "Шалгагддаггүй") || !strings.Contains(out, "TATAR-NET-004") {
		t.Errorf("mongolian output (exit %d) is missing the not-checked list:\n%s", code, out)
	}
}
