package canonical

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// scripts/check-authorship.py keeps bots, AI tools and company names out of the
// author, co-author and contributor records (the GitHub Contributors list is built
// from them and cannot be edited afterwards). A guard that cannot fail is worse than
// none, so this builds throwaway repositories and checks the three exit codes:
// 0 clean, 1 a forbidden identity, 2 cannot tell (a shallow clone is never "clean").
func TestCheckAuthorshipScript(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		if py, err = exec.LookPath("python"); err != nil {
			t.Skip("no python interpreter on PATH")
		}
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git on PATH")
	}
	script, err := filepath.Abs("../../scripts/check-authorship.py")
	if err != nil {
		t.Fatal(err)
	}

	git := func(dir string, env []string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), append([]string{
			"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_SYSTEM=" + os.DevNull,
		}, env...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	// repo builds a repository whose commits carry the given (author, message) pairs.
	repo := func(commits ...[3]string) string {
		dir := t.TempDir()
		git(dir, nil, "init", "-q", "-b", "master")
		for i, c := range commits {
			name, email, msg := c[0], c[1], c[2]
			if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte{byte('a' + i)}, 0o600); err != nil {
				t.Fatal(err)
			}
			git(dir, nil, "add", "f.txt")
			git(dir, []string{
				"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + email,
				"GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + email,
			}, "commit", "-q", "-m", msg)
		}
		return dir
	}
	human := [3]string{"Enkhbat.O", "me@example.org", "feat: a change"}

	if got := exitCode(t, py, script, repo(human)); got != 0 {
		t.Errorf("a human author: exit %d, want 0", got)
	}
	// Free text that merely MENTIONS a bot is fine; the roadmap has to talk about it.
	mention := [3]string{"Enkhbat.O", "me@example.org", "docs: review the Dependabot PRs\n\nDependabot, Claude and PSSA are named here as text only."}
	if got := exitCode(t, py, script, repo(mention)); got != 0 {
		t.Errorf("a message that only mentions a bot: exit %d, want 0", got)
	}
	// A real human co-author is fine.
	pair := [3]string{"Enkhbat.O", "me@example.org", "feat: pair work\n\nCo-authored-by: Yalguun T <y@example.org>"}
	if got := exitCode(t, py, script, repo(pair)); got != 0 {
		t.Errorf("a human co-author: exit %d, want 0", got)
	}

	bad := map[string][3]string{
		"bot author":      {"dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com", "ci: bump x"},
		"AI author":       {"Claude", "noreply@anthropic.com", "feat: y"},
		"company author":  {"PSSA", "info@example.org", "feat: z"},
		"AI co-author":    {"Enkhbat.O", "me@example.org", "feat: y\n\nCo-Authored-By: Claude <noreply@anthropic.com>"},
		"bot sign-off":    {"Enkhbat.O", "me@example.org", "feat: y\n\nSigned-off-by: dependabot[bot] <support@github.com>"},
		"session trailer": {"Enkhbat.O", "me@example.org", "feat: y\n\nClaude-Session: https://example.org/s/1"},
		"generated line":  {"Enkhbat.O", "me@example.org", "feat: y\n\n🤖 Generated with [Claude Code](https://example.org)"},
	}
	for name, c := range bad {
		// The offending commit is NOT the last one: history is checked, not just the tip.
		dir := repo(c, human)
		if got := exitCode(t, py, script, dir); got != 1 {
			t.Errorf("%s: exit %d, want 1", name, got)
		}
	}

	// An identity file naming a bot fails too.
	dir := repo(human)
	if err := os.WriteFile(filepath.Join(dir, "CONTRIBUTORS.md"), []byte("- Enkhbat.O\n- dependabot[bot]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := exitCode(t, py, script, dir); got != 1 {
		t.Errorf("CONTRIBUTORS.md naming a bot: exit %d, want 1", got)
	}

	// Cannot tell is never silent: a shallow clone hides older commits.
	src := repo(bad["bot author"], human)
	shallow := filepath.Join(t.TempDir(), "shallow")
	git(filepath.Dir(shallow), nil, "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), shallow)
	if got := exitCode(t, py, script, shallow); got != 2 {
		t.Errorf("shallow clone: exit %d, want 2", got)
	}
	if got := exitCode(t, py, script, filepath.Join(t.TempDir(), "missing")); got != 2 {
		t.Errorf("missing directory: exit %d, want 2", got)
	}
}
