package canonical

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The daily workflows run scripts/check-unmapped.py on LIVE scanner output, where
// an upstream rule rename actually shows up. A guard that cannot fail is worse
// than none, so this runs the script on crafted results and checks its three exit
// codes: 0 clean, 1 a new unmapped rule, 2 cannot tell (never silent).
func TestCheckUnmappedScript(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		if py, err = exec.LookPath("python"); err != nil {
			t.Skip("no python interpreter on PATH")
		}
	}
	dir := t.TempDir()
	baseline := filepath.Join(dir, "baseline.json")
	writeJSON(t, baseline, map[string]map[string]string{
		"trivy":   {"KSV-0020": "no control"},
		"checkov": {"CKV_K8S_40": "no control"},
	})

	run := func(unmapped map[string][]string) int {
		runs := []map[string]any{{"scanner": "popeye", "status": "ok"}} // a scanner with nothing unmapped
		for scanner, rules := range unmapped {
			runs = append(runs, map[string]any{"scanner": scanner, "unmapped_rules": rules, "unmapped_count": len(rules)})
		}
		res := filepath.Join(dir, "scan-result.json")
		writeJSON(t, res, map[string]any{"metadata": map[string]any{"scanner_runs": runs}})
		return exitCode(t, py, "../../scripts/check-unmapped.py", res, baseline)
	}

	if got := run(map[string][]string{}); got != 0 {
		t.Errorf("no unmapped rules: exit %d, want 0", got)
	}
	// Same rule, spelled the way a scanner may print it: must still match.
	if got := run(map[string][]string{"trivy": {"AVD-KSV-0020"}, "checkov": {"CKV_K8S_40"}}); got != 0 {
		t.Errorf("baseline rules (alternate spelling): exit %d, want 0", got)
	}
	if got := run(map[string][]string{"trivy": {"KSV-0020", "KSV-0099"}}); got != 1 {
		t.Errorf("a new unmapped rule: exit %d, want 1", got)
	}
	// A baseline rule for ANOTHER scanner is not an excuse.
	if got := run(map[string][]string{"kubescape": {"KSV-0020"}}); got != 1 {
		t.Errorf("rule listed under a different scanner: exit %d, want 1", got)
	}

	bad := filepath.Join(dir, "no-runs.json")
	writeJSON(t, bad, map[string]any{"metadata": map[string]any{}})
	if got := exitCode(t, py, "../../scripts/check-unmapped.py", bad, baseline); got != 2 {
		t.Errorf("result without scanner_runs: exit %d, want 2", got)
	}
	if got := exitCode(t, py, "../../scripts/check-unmapped.py", filepath.Join(dir, "missing.json"), baseline); got != 2 {
		t.Errorf("missing result file: exit %d, want 2", got)
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func exitCode(t *testing.T, name string, args ...string) int {
	t.Helper()
	err := exec.Command(name, args...).Run()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	t.Fatalf("%s %v: %v", name, args, err)
	return -1
}
