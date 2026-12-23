#!/usr/bin/env python3
"""
Fail when a bot, an AI tool or a company name is recorded as an author, a
co-author or a contributor of this repository.

WHY. This is a personal open-source project with human contributors only. The
GitHub "Contributors" list is built from the commit authors on the default
branch, so one merged Dependabot PR, or one commit with an AI tool's
"Co-Authored-By" line, puts that name there permanently -- history is not
rewritten on a public repository. Policy lives in a person's head until it fails;
this makes it a failing build instead.

WHAT IT READS (identity only, never free text):
  * author and committer name + email of every commit reachable from HEAD
  * trailer lines that name a person: Co-authored-by, Signed-off-by, Reviewed-by,
    Acked-by, Tested-by, Reported-by, Suggested-by, Helped-by, Assisted-by,
    Generated-by and Claude-Session, plus a "Generated with ..." line
  * CONTRIBUTORS*, AUTHORS*, CITATION.cff and .github/CODEOWNERS if present

A commit message that merely MENTIONS Dependabot in a sentence is not flagged:
the roadmap has to be able to talk about it.

Usage:  check-authorship.py [repo-dir]

Exit codes:
  0  no forbidden identity found
  1  at least one forbidden identity found   (lists commit and reason)
  2  could not determine the answer          -- NEVER silent; includes a
     shallow clone, where older commits are invisible (use fetch-depth: 0)
"""

import glob
import os
import re
import subprocess
import sys

# One place to edit. Matched case-insensitively against identity strings.
FORBIDDEN = [
    r"\[bot\]",
    r"dependabot",
    r"renovate",
    r"github-actions",
    r"claude",
    r"anthropic",
    r"openai",
    r"chatgpt",
    r"copilot",
    r"gemini",
    r"pssa",
    r"professional security service",
]
FORBIDDEN_RE = re.compile("|".join(FORBIDDEN), re.IGNORECASE)

TRAILER_RE = re.compile(
    r"^\s*(co-authored-by|signed-off-by|reviewed-by|acked-by|tested-by|reported-by|"
    r"suggested-by|helped-by|assisted-by|generated-by|claude-session)\s*:",
    re.IGNORECASE,
)
GENERATED_RE = re.compile(r"^\s*\W*\s*generated with\b", re.IGNORECASE)

IDENTITY_FILES = ["CONTRIBUTORS*", "AUTHORS*", "CITATION.cff", ".github/CODEOWNERS"]


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )


def main(argv):
    repo = argv[1] if len(argv) > 1 else "."
    if not os.path.isdir(repo):
        print(f"check-authorship: {repo!r} is not a directory", file=sys.stderr)
        return 2

    probe = git(repo, "rev-parse", "--is-shallow-repository")
    if probe.returncode != 0:
        print(f"check-authorship: not a git repository: {probe.stderr.strip()}", file=sys.stderr)
        return 2
    if probe.stdout.strip() == "true":
        print("check-authorship: shallow clone, older commits are invisible; "
              "check out with fetch-depth: 0", file=sys.stderr)
        return 2

    log = git(repo, "log", "HEAD", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e")
    if log.returncode != 0:
        print(f"check-authorship: git log failed: {log.stderr.strip()}", file=sys.stderr)
        return 2

    problems = []
    commits = 0
    for record in log.stdout.split("\x1e"):
        record = record.strip("\n")
        if not record.strip():
            continue
        parts = record.split("\x1f", 5)
        if len(parts) != 6:
            print("check-authorship: unreadable git log record", file=sys.stderr)
            return 2
        sha, an, ae, cn, ce, body = parts
        commits += 1
        for label, value in (("author", f"{an} <{ae}>"), ("committer", f"{cn} <{ce}>")):
            m = FORBIDDEN_RE.search(value)
            if m:
                problems.append(f"{sha[:10]}  {label} {value!r} matches {m.group(0)!r}")
        for line in body.splitlines():
            if TRAILER_RE.match(line) or GENERATED_RE.match(line):
                m = FORBIDDEN_RE.search(line)
                if m:
                    problems.append(f"{sha[:10]}  trailer {line.strip()!r} matches {m.group(0)!r}")

    if commits == 0:
        print("check-authorship: no commits found", file=sys.stderr)
        return 2

    for pattern in IDENTITY_FILES:
        for path in sorted(glob.glob(os.path.join(repo, pattern))):
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    m = FORBIDDEN_RE.search(line)
                    if m:
                        problems.append(f"{os.path.relpath(path, repo)}:{n}  matches {m.group(0)!r}: {line.strip()[:80]!r}")

    if problems:
        print(f"check-authorship: {len(problems)} forbidden identity record(s) "
              f"in {commits} commit(s):")
        for p in problems:
            print("  " + p)
        print("\nBots, AI tools and company names must not appear as authors, "
              "co-authors or contributors.\nApply a bot's change by hand in your "
              "own commit; do not merge the bot's PR.")
        return 1

    print(f"check-authorship: ok ({commits} commits, no forbidden identity)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
