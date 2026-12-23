# TATAR-Kuber — Roadmap

> Versions and dates are indicative, not commitments. The North Star drives priorities;
> each release is a step toward it. (Монгол хувилбар доор — see below.)

## North Star

**The unified, bilingual Kubernetes security posture platform.**
One command locally → one continuous service in-cluster → one dashboard and one audit-ready
report for engineers, auditors and CISOs alike — in **English and Mongolian**.

TATAR-Kuber is the **aggregation + canonical-control + risk + reporting layer** for Kubernetes
security: pluggable scanner adapters feed a single, de-duplicated, explainable source of truth.
Not another scanner — the layer that makes every scanner speak one language.

Guiding principles: read-only first · scanner-agnostic · explainable over opaque · bilingual by
default · minimal supply chain · audit-grade output.

---

## v1.0.0 — Foundation ✅ (shipped)

Orchestrator + canonical control model + dedup + confidence + blind-shot + explainable risk;
4 scanners (Trivy · Kubescape · Checkov · Popeye); parallel Live Mode B (validated on a real
`kind` cluster in CI); JSON / SARIF / HTML (bilingual); CI/CD gatekeeper + GitHub Action;
distribution via brew / curl / Docker; govulncheck + gosec in CI.

---

## v1.0.1 / v1.0.2 — Accountability ✅ (shipped)

Theme: **a scanner that contributes nothing must never look like one that found nothing.**

An audit of v1.0.0's own live run showed all 11 findings came from Kubescape alone — Trivy and
Popeye were detected, versioned in the report, and silently contributing zero. Fixed, then the
same audit method was turned on the mapping registry itself.

- **`metadata.scanner_runs[]`** — per-scanner status / duration / findings / unmapped rules,
  surfaced as a *Scanner coverage* table in the report. Graceful degradation is no longer silent.
- **Raw scanner output kept** as evidence in `<out>/raw/` (the same layout `--raw-dir` accepts,
  so any scan is re-processable and auditable).
- **Mapping audit against upstream definitions** — Popeye 7 of 10 mappings wrong, Kubescape 6 of
  28 (two swapped pairs), Checkov 2 of 18, Trivy 0 of 11. All fixed and pinned by tests that force
  any new rule to have its meaning verified.
- **Mode A validated** — a new no-cluster [static-scan workflow](.github/workflows/static-scan.yml)
  runs real Checkov weekly; the real-cluster workflow now asserts **each** scanner individually.
- **Curated severity wins** — a linter's log level no longer overrides a control's
  `default_severity`; adapters set severity only when the scanner gives a real security rating.
- **Pod → controller rollup** (v1.0.2) — Popeye lints a Pod while Trivy/Kubescape lint its
  Deployment, so one pod-template violation was counted twice (and once per replica). Pod-scoped
  findings are now moved onto their owning controller *before* dedup. No cluster call, no guessing:
  a controller-level finding for the same canonical control must already exist in the same
  namespace, and the pod name must be that controller's name plus a suffix from
  `rand.SafeEncodeString`'s vowel-free alphabet — so `api-598c4dc6b8-ldjqq` rolls up to `api`,
  `api-canary` does not. Moved pods stay in the evidence, counts appear in `metadata.rollup`, and
  `--no-rollup` disables it.
- **Correctness fixes** (v1.0.2) — namespace asset context is token-matched (`non-production` is no
  longer scored as production), blind-shot rules are validated at registry load, never-matched
  suppressions and policy rules naming unknown controls are reported, and SARIF findings with a
  file path emit a real file:line location.

---

## v1.0.3 — Trending & honest provenance ✅ (shipped)

Theme: **an audit is not a one-off, and a report must not misstate how it was produced.**

- **Scan trending / diff** — `diff --old a.json --new b.json` compares two scans by the stable
  finding ID: new / fixed / worsened / improved / unchanged, per-severity and score deltas,
  `--fail-on-new <severity>` for CI, and text or JSON output. Because a lower count is not
  always good news, it also diffs `metadata.scanner_runs`: a scanner that used to produce
  findings and now produces none is flagged **COVERAGE REGRESSED** rather than read as "fixed".
  Comparisons that cannot be trusted — different cluster, different mode, one side scanned with
  `--no-rollup` — are called out as warnings instead of silently producing a misleading diff.
- **Language moved from scan to report** — `report --lang en|mn` renders either language from
  one `scan-result.json`, so a second language no longer means re-running the scanners and
  hitting the cluster again. It applies to JSON, SARIF and HTML alike, leaves the source file
  untouched (so `metadata.result_hash` stays valid), and refuses a language the registry does
  not carry instead of silently falling back to English.
- **`scan_mode` tells the truth** — an offline `--raw-dir` ingest reported itself as `remote`,
  claiming a live cluster scan it never performed. It is now `offline`, which also restores
  `diff`'s mode-mismatch warning between a live scan and a replayed one.
- **Version drift guard** — `metadata.tatar_version` comes from a constant that release tooling
  cannot inject, so a release could ship a binary reporting one version and writing another
  into every report and SARIF file. A test now fails when the two disagree.
- **Daily scanner guard** — the live and static workflows run every day instead of weekly, and
  an installer outage no longer sinks the whole run: each install retries, and a scanner that
  still fails is surfaced as `unavailable` while the rest of the scan proceeds.

---

## v1.0.4 — Saying what it actually is ✅ (shipped)

Theme: **close the gap between what the tool does and what it says about itself.**
Every item below was a place where something working was described wrongly, and nothing
turned red.

- **`attest` — the declared gap can now be closed.** Controls no scanner checks get a human's
  signed decision: a reason, a name, and a **mandatory expiry**. `non-compliant` fails the gate
  at the control's severity; an expired attestation counts as unchecked again and `gate` says so
  by name. Attestations live in their own block, never in `findings`, so `found_by` never claims
  a scanner saw something it did not — and `result_hash`, which covers only the findings, stays
  valid.
- **The audit deliverable** — `report --format audit` renders a paged, self-contained, bilingual
  report (scope, method, what did not run, the score and its derivation, attested controls,
  findings by control); `--format pdf` converts the same document with a browser or
  `wkhtmltopdf` already on the machine, and **refuses clearly** when none is present rather than
  writing an empty file.
- **`top`** — ranks a finished scan twice: workloads by summed severity, and controls by how
  many distinct resources they hit. The second table is usually the one that matters — one
  control failing across thirty workloads is one fix, not thirty. Read-only.
- **`confidence_reason`** — `confidence: HIGH` collapsed 70 single-scanner findings, 4
  corroborated ones and 1 heuristic into one word. Each finding now says which it is.
- **Control descriptions reach the report** — 33 curated descriptions sat in the registry
  while 70 of 75 findings printed none. Now bilingual, and scanner-written text is no longer
  overwritten by them.
- **Per-platform checksum pins** — one checksum per scanner was correct on linux/amd64 and a
  mismatch everywhere else, read as a corrupt download rather than an unpinned platform.
  Twelve pins now, each read from the release's own published checksum file.
- **Pin drift is watched** — three of four pins went stale within twelve days and nothing
  said so. A daily job compares each pin against upstream and keeps one issue open; a check
  that cannot reach the API fails rather than reporting "current".
- **Least privilege, honestly** — the suggested ClusterRole asked for Secret read access with
  a comment claiming it would not read the values. RBAC cannot do that; `get`/`list` return
  the whole `data:` field. The permission is gone.
- **Windows** — `update` now refuses clearly instead of failing obscurely (the catalogue
  carries no Windows assets), and CI builds and tests on Windows. The docs parity check,
  which could never pass on the maintainer's own machine, now does.
- **SBOM per release**, schema versioning policy with a frozen `required` list, English
  adapter strings, tightened output file permissions (scan results are a list of a cluster's
  weaknesses, not world-readable data), and the registry no longer misstates when it changed.
- **First outside contribution** — 13 commits from [fg0x0](https://github.com/fg0x0), and
  CONTRIBUTING now states what a change has to show.

---

## v1.0.7 — Every rule gets a decision ✅ (shipped 2026-12-23)

Theme: **the tool says what it covers, and a scanner changing under it can no longer lower that quietly.**

- **Unmapped rules fail the build** — `schema/unmapped-baseline.json` lists the rules left out on purpose,
  each with its reason; any other unmapped rule fails `go test` and the daily scans.
- **Eight rules got a decision** — seven Checkov rules and Popeye `POP-104` are mapped (the demo corpus
  gains two findings, the Lab corpus goes 69 → 71, no score or existing ID moves); `POP-105`, `POP-307`
  are listed with a reason.
- **`doctor --controls`** and a measured README "Numbers" section, both tied to `docs/coverage.md` by tests.
- **A README that says what it installs and where** — install paths pinned to a release, Windows stated,
  scanner network behaviour written down, one file per language.
- **Trivy 0.77.0 pinned** (issue #15) — checksums read from the release's own file, both archives
  downloaded and matched, the same 20 rules as 0.76.1, and the CI `update` run installed and checked it.
- **Seven dependency updates applied by hand**; this was the first release to run them
  (goreleaser-action 7, docker/login-action 4, syft 0.24.3, golang 1.27 builder) and it passed.
- **`authorship` check and a deterministic `TestRun_Concurrent`.**

---

## v1.0.6 — Checking what the tool trusts ✅ (shipped)

Theme: **the tool's own inputs, programs and evidence, held to the standard it applies to a cluster.**

- **The gate checks the file it is given** — result hash, counts and score are recomputed; a file
  that disagrees with itself is refused. A consistency check, not a signature.
- **Scanners are untrusted programs** — the report records which binary ran and its SHA-256; a binary
  changed after `update` verified it is not run; forge credentials are withheld; Kubescape and Popeye
  network behaviour was measured instead of assumed.
- **Evidence is sealed** — `raw/SHA256SUMS`, and `--raw-dir` refuses a directory that no longer matches.
- **Bounded inputs, fuzz tests, a Content-Security-Policy on reports**, and a supply chain where every
  action and base image is pinned and CI installs scanners through `update`.

---

## v1.0.5 — Doing to ourselves what we demand of others ✅ (shipped)

Theme: **every rule this tool enforces on a cluster, applied to the tool's own pipeline.**

- **`update` installed scanners `doctor` could not see** — `update` leaves the binary inside a
  directory, and the resolver looked for a file there and rejected the directory. Every scanner
  it installed was invisible to `doctor` and to every live scan, with no error from either.
- **The regression net moved to the side it guards** — the Lab corpus now runs inside this
  repository's CI on every push, and the run asserts every scanner contributed something, which
  the count-based `verify-lab` cannot see.
- **The pin is now what CI exercises** — the daily workflows install *latest* on purpose; a
  second job installs from `tools.lock.yaml` with `tatar-kuber update` and checks the pinned
  trivy's rule IDs still resolve. That job found, on its first run, that `update` installed
  scanners `doctor` could not see.
- **Upstream is watched where it actually moves** — pin drift raises only on a minor/major gap
  or a pin older than 90 days, and kubescape's rule *meanings* are compared daily against the
  published library, because kubescape downloads its rules and they change with no version bump.
- **Release integrity** — third-party Actions pinned to commit SHAs with Dependabot keeping them
  reviewed; report files written `0600`, not just `scan-result.json`.

---

## After v1.0.7 — waiting, deferred, declined (the list below "Done" is what v1.0.7 shipped)

**Done after v1.0.6 — shipped in v1.0.7**

- **README in two files** — `README.md` (English) and `README.mn.md` (Mongolian), each with an
  "English · Монгол" line at the top. The tests read both: the language line must exist, flags and
  headings must match, and the release badge, build example, status line and package count are
  checked in each.
- **Seven dependency updates applied by hand, the pull requests closed** (`98aba5a`) — checkout 7.0.1,
  upload-artifact 7.0.2, goreleaser-action 7.3.0, docker/login-action 4.8.0, syft 0.24.3, builder image
  golang 1.27, distroless digest. Each action SHA was compared with the commit its release tag points to.
  One commit under the maintainer, so no bot commit is in the history and the Contributors list is
  unchanged. CI, static-scan, real-cluster, Pages and Release notes ran green on it; `release.yml`
  (goreleaser-action 7, docker/login-action 4, syft) and the Dockerfile builder on golang 1.27 are only
  exercised by the next release, so the first release after this one is also their test.
- **Module Overview** — `tatar-kuber doctor --controls` prints the controls, what each scanner can reach
  (controls and rules) and the control no scanner checks, in English or Mongolian, with no scanner or
  cluster. It uses `Registry.Coverage()`, which `TestCoverageMatchesDoc` ties to `docs/coverage.md`.
- **README: a "Numbers" section and a link row** — the table gives the controls, the mapped rules per
  scanner and the demo-corpus figures (112 reported → 77 in the report, 25 controls reached, 4 findings
  seen by more than one scanner, risk 19 / Critical), each with the command that reproduces it.
  `TestREADMENumbersMatchTheirSources` compares every row with `docs/coverage.md` and
  `testdata/golden/demo.json`. The Lab corpus counts are deliberately not copied: they live in the Lab
  repository, change with it (69 → 71 this month) and no test here could keep a copy honest.
- **Install paths pinned** — the README installs the release's `install.sh` by tag and quotes its SHA-256,
  runs the binary with `VERSION=v…`, uses the image tag `1.0.6` instead of `:latest` and
  `go install …@v1.0.6`; `TestREADMEInstallIsPinned` fails if any of these names an old release, if the
  hash no longer matches `install.sh`, or if `:latest`, `@latest` or `/master/install.sh` comes back.
  `install.sh` itself still says `master` in its header comment; editing it would change the hash the
  README quotes for the last release, so that waits for the next one.
- **Windows stated in the README** — a `.zip` per release, CI builds and tests there, `install.sh` and
  `update` do not work, the scanners are installed by hand and the checksum pins do not cover them.
- **Network behaviour of the scanners** — a README paragraph, and `docs/security.md` now says that
  Trivy was **not measured**, why a live scan needs the internet, and that `TRIVY_SKIP_DB_UPDATE=true`
  with a filled cache is untried. Still open: measure Trivy's destinations the way Kubescape's were,
  and a real offline switch (item 9 below).
- **kind setup retried once** — `real-cluster` tries `helm/kind-action` again after a pause when the
  first attempt fails (the `kubectl` download flake), then checks `kubectl` and the cluster with a clear
  message. Not yet proven by a failing run, only by the green ones.
- **The unmapped gate fired on a live run, and was right to** — a hand-started `real-cluster` run failed
  on three Popeye rules that earlier runs had not shown (the same commit passed in the push-triggered run,
  so the set differs from run to run). Decisions, each with its reason: `POP-104` "No readiness probe" is
  mapped to `TATAR-OPS-001` (a behaviour change for v1.0.7 release notes; the demo and Lab corpora contain
  no such finding, so no committed number moved); `POP-105` "port# instead of a named port" is a style hint
  and `POP-307` "Pod references a non existing ServiceAccount" was reported for kind system pods whose
  ServiceAccounts exist, so both are in `schema/unmapped-baseline.json` with that reason. Open: find out why
  `POP-307` is a false positive on kind and why the Popeye rule set differs between runs.
- **Authors are people** — `scripts/check-authorship.py` and the `authorship` CI job fail when a bot,
  an AI tool or a company name is an author, co-author or contributor (`TestCheckAuthorshipScript`).
- **Unmapped rules fail the build** — `schema/unmapped-baseline.json` lists the rules that are
  deliberately unmapped, each with a reason; one that is neither mapped nor listed fails `go test` and
  the daily `static-scan` / `real-cluster` workflows (`scripts/check-unmapped.py`).
- **Seven Checkov rules mapped** (shipped in v1.0.7, a behaviour change) — `CKV_K8S_30` →
  `TATAR-CON-008`, `CKV_K8S_42` → `TATAR-RBAC-005`, `CKV2_K8S_1…5` → `TATAR-RBAC-003`. Each title was
  read from real Checkov output. On the demo corpus this adds two findings on
  `clusterrolebinding/too-powerful-binding` (RBAC-003, RBAC-005); the score and every existing finding ID
  are unchanged. Release notes must say so.

**Waiting, after v1.0.7**

1. **Open issue #15** — the Trivy part is done (pinned 0.77.0 in v1.0.7). Checkov (3.4.15) and Kubescape
   (4.0.21) are still patch releases ahead of what is checked; the drift workflow keeps the issue current.
   Kubescape's pin moves the same way Trivy's did: checksums from its own file, then the rule checks.
2. **Release signing and provenance (cosign)** — postponed by the maintainer. Now that a release has run
   with the new actions, there is a pipeline to test it on.
3. **Module Overview** — ✅ shipped in v1.0.7.
4. **OpenSSF Scorecard** — the criteria that need an API token are run by the maintainer, later.
5. **Comparison with Tatar-Triage** — later; needs a local clone to compare `CHANGELOG.md`,
   `CONTRIBUTORS.md` and the workflows properly.
6. **Dependabot rights** — whether to cut `open-pull-requests-limit` or drop the release-path
   packages from `dependabot.yml`.
7. **Small leftovers** — the header comment of `install.sh` still says `master` (editing it changes the
   hash the README quotes, so it goes in a release and the README moves with it); Windows scanner assets
   are not in the catalogue, so `update` does not work there; why `POP-307` is a false positive on kind
   and why Popeye's rule set differs between runs; Trivy's network destinations are still not measured.

**Deferred**

- **Image-signature check** — flag images in the scanned cluster that carry no cosign signature.
  A real gap (`TATAR-IMG-004` only catches an unapproved registry), but the work is the size of a
  5th scanner: a pinned tool, an adapter, image discovery, a registry entry, docs in both
  languages and CI. It belongs with the "5th scanner adapter" item below.

**Declined, with the reason**

- **Web shell signatures in images** — pattern matching on `eval(` and `<%` also matches ordinary
  frameworks and admin panels, and the signatures need constant updating. That is malware
  detection, not posture.
- **Detecting command-and-control traffic (messaging APIs) from pods** — that needs runtime
  traffic inspection, the job of Falco/Tetragon (see [`docs/scope.md`](docs/scope.md)). The posture
  side is already covered by `TATAR-NET-001` and `TATAR-NET-002`.
- **A `--non-interactive` flag** — the CLI has no prompt to switch off.
- **README logo, "Why" bullets, competitor comparison** — cosmetic, or claims that would have to be
  verified one by one. Can be reconsidered.

---

## From an outside review (December 2026) — what held up

A reviewer read the whole repository and wrote fourteen findings. Each was checked against the code.
What is true is listed here to be fixed; what is not is listed with the reason.

**Fixed on the spot**

- **Licence mismatch** — this file said "MIT-licensed" while `LICENSE` and the README say
  Apache-2.0. Corrected in both languages.

**True, to do (suggested order)**

1. **Dedup key is too coarse** — it is `control | resource | namespace`, so two containers of one Pod
   that both run as root become one finding. Add the container (or path / file:line) to the key and keep
   the Pod → controller rollup as it is.
2. **Kubescape's rules are fetched at scan time**, so pinning the binary does not pin what it checks.
   Fetch the rule set once, hash it, record the hash in `tools.lock.yaml`, and have a `--rules-dir`-style
   option use it. Extend `scripts/check-kubescape-rules.py` from names to severities and parameters.
3. **Cosign is a stub** (`NoSignatureVerifier` verifies nothing). The `unverified` state should be
   written into the output, not only printed to the console. Same work as the release-signing item above.
4. **Upstream rule drift** — ✅ done. A rule that is neither mapped nor listed (with a reason) in
   `schema/unmapped-baseline.json` now fails `go test` and the daily `static-scan` / `real-cluster`
   workflows (`scripts/check-unmapped.py`). Still open: a rule-ID snapshot per scanner in the lock.
5. **Risk multipliers are hand-picked** (`1.2 / 1.0 / 0.8`, production `1.5`, internet-facing `1.5`,
   LOW cap `10`) and not calibrated. Calibrate on the Lab corpus, make them settable in
   `.tatar-kuber.yaml`, and show heuristic controls apart from the score.
6. **`verify-lab` counts, it does not attribute** — one scanner losing a control is hidden when another
   covers it. Record each scanner's expected contribution and check it. The corpus format belongs to
   the `tatar-kuber-lab` repository.
7. **Windows is stated nowhere in the README** — ✅ done (see above). Adding Windows scanner assets to
   the catalogue is still open and would make `update` work there.
8. **Install paths use moving targets** — ✅ done (see above).
9. **No `--offline`, and the Trivy database download is undocumented** — the README line and the
   `docs/security.md` paragraph are done. Open: measure Trivy's destinations, then a real `--offline` flag
   that uses a pre-fetched cache (Trivy's own switches exist; the tool does not yet drive them).
10. **This roadmap is too large for the project** — 48 KB, with an operator, a dashboard, multi-cluster
    and an MCP server. Split it into "Next 6 months" (below) and "Vision", and stop numbering Vision
    items as releases.
11. **Control count** — 33 controls is thin against the CIS benchmark. The CIS references already exist
    per control (21 of them in the registry); the gap is checks, so the kube-bench adapter moves to the
    front of the 5th-scanner item, and CIS mapping to the front of Release 2 rather than waiting for v2.
12. **The engineering documents are Word first** — `.md` copies exist and are checked, but an edit to
    the `.md` has to be redone in Word. Make Markdown the source and Word the export (pandoc).
13. **One maintainer** — add five to ten `good first issue` tasks (for example `doctor --controls`,
    checking the Mongolian control text, the docx/md work) and run OpenSSF Scorecard.

**Not accurate**

- "Nothing leaves the machine" — the README does not say this, and `docs/security.md` lists the
  destinations each scanner contacts. The real gap is item 9.

**Low: a flaky step in `real-cluster`**

- The run of 2026-12-15 failed because `helm/kind-action` downloaded `kubectl` and got an XML error
  page from the download server instead of the binary (`kubectl: line 1: syntax error`); the next runs
  passed. `kind` itself is checksum-verified by the action, `kubectl` is not. Options: retry the step,
  or check `kubectl version --client` right after it and fail with a clear message.
  ✅ Both are in: the action is retried once after a pause and `kubectl` is checked.
- `TestRun_Concurrent` (`internal/orchestrator`) asserts the adapters ran in parallel by wall-clock time
  (under 400 ms). With every package testing at once it measured 411 ms and failed; alone it passes
  every time. Assert on overlap (start and end times of the fake adapters) instead of on a fixed budget.
  ✅ Fixed in v1.0.7: the four fake adapters wait for each other inside `Scan`, so the test no longer
  depends on how busy the machine is.

**Next 6 months (the short list)**

kube-bench adapter · container-level dedup · Kubescape rules pinned · cosign with `unverified` in the
output · CIS mapping · calibrated risk multipliers.

---

## Release 2 (v2.0) — Depth & the audit deliverable 🎯

Theme: **make it the tool a security auditor reaches for.**

- **Audit report: the compliance section** — the paged bilingual report and its PDF shipped in
  v1.0.4 (`report --format audit|pdf`). What it still lacks is the compliance view described in
  the next item.
- **Compliance mapping** — map canonical controls to **CIS Kubernetes Benchmark, NSA/CISA
  Hardening, ISO/IEC 27001 Annex A, MITRE ATT&CK for Containers**; add a compliance view/section
  to the report ("X% aligned, these gaps").
- **Expanded control coverage** — grow the canonical registry well beyond the current set;
  broaden per-scanner rule mappings. Gaps the v1.0.2 audit already surfaced, visible in every
  report: `TATAR-NET-004` (Ingress without TLS) has no scanner rule mapped at all (since v1.0.4
  it can be closed by `attest`, but no scanner checks it); and these are
  deliberately unmapped for want of a matching control — Trivy `KSV-0020/0021` (low UID/GID),
  `KSV-0110` (default namespace); Kubescape `C-0079` (a single CVE), `C-0055` (Linux hardening),
  `C-0054` (cluster internal networking); Checkov `CKV_K8S_40` (high UID), `CKV_K8S_21` (default
  namespace), `CKV_K8S_18` (hostIPC), `CKV_K8S_43` (image digest), `CKV_K8S_27` (docker socket —
  deserves its own critical control).
- **Object-aware Mode A for Trivy** — `trivy config` works on manifests but names no Kubernetes
  object (only file:line plus a prose message in five shapes), so file-scoped reporting would
  merge several identical violations in one file into one finding. Needs manifest parsing.
- **5th scanner adapter** — prove the pluggable promise and deepen coverage (candidates:
  kube-bench for CIS node checks, kubeaudit, or Terrascan). One clean adapter = one PR.
- **Waiver/suppression maturity** — richer `.tatar-kuber.yaml` policy, expiring waivers with
  audit trail, per-team baselines.
- **README: a measured "Numbers" section and a link row** — ✅ done in v1.0.7.

---

## Release 3 (v3.0) — Continuous & platform 🚀

Theme: **from point-in-time CLI to a living security posture service.**

- **Continuous mode / in-cluster operator** — scheduled scans (CronJob or lightweight operator),
  storing history; posture that updates itself.
- **Web dashboard** — served HTML with trend charts, multi-namespace drill-down, and the
  bilingual views; static-generated first, then a served UI.
- **Findings lifecycle + persistence** — OPEN → ACKNOWLEDGED → FIXED → VERIFIED (the schema
  already defines these), tracked across scans.
- **Multi-cluster aggregation** — one posture view across many clusters / environments.
- **Notifications & integrations** — Slack / Teams / email on new-critical or regression; export
  to Jira / DefectDojo; webhook events.
- **Team features** — org policies, RBAC, audit log.
- **MCP server (read-only first)** — expose the posture as tools an assistant can call, so an
  engineer can ask "what changed since last week" or "why is this CRITICAL" in plain language.
  TATAR-Kuber is unusually well suited to this: the answer to "why" is already machine-readable
  (`canonical_control`, `found_by`, `confidence`, `risk_factors`, `attack`), so the model reads
  rather than guesses. Deliberate constraints, decided up front:
  - **Read-only to start.** Tools that analyse an existing `scan-result.json` (`top_risks`,
    `findings(filter)`, `explain(id)`, `diff`) come first — fast, no credentials, no blast radius.
    A live `scan` holds a kubeconfig and takes minutes; it comes last, behind an explicit
    confirmation, and never returns the kubeconfig itself.
  - **Summarise, never dump.** A 300-finding result would fill the model's context. Every tool
    filters or aggregates; none returns the whole file.
  - **Findings are data, not instructions.** Image names, annotations, secret matches and scanner
    messages are attacker-influenced strings. The server marks them as untrusted content, so a
    security tool never becomes the injection path into the assistant.
  - Order: after v2. MCP is a distribution channel, not the differentiator — mapping accuracy is.
    A connected tool that answers confidently and wrongly is worse than no integration.

---

## Beyond v3 — the bold vision

- **The open-source KSPM layer** — the de-facto open layer that unifies K8s security scanners
  into one canonical, explainable, bilingual posture. Free and Apache-2.0-licensed, in every release.
- **Compliance-as-evidence** — generate ISO 27001 / CIS / regulatory **evidence packs**
  (bilingual) straight from a scan — turning a scan into an audit artifact.
- **Beyond Kubernetes** — extend the canonical model outward to cloud posture (CSPM) and IaC at
  scale, keeping the same "many scanners → one truth" philosophy.
- **Adapter ecosystem** — a documented adapter SDK so the community adds scanners; TATAR-Kuber
  becomes the aggregation standard, not a single tool.

Be ambitious: the end state is a platform, and a 5th (or 15th) scanner is just another adapter.

---

# TATAR-Kuber — Замын зураг (Монгол)

> Хувилбар, огноо нь чиглэл заасан төлөвлөгөө — амлалт биш. Алсын хараа (North Star) тэргүүлэх
> ач холбогдлыг тодорхойлно; release бүр түүн рүү хийх нэг алхам.

## Алсын хараа (North Star)

**Нэгдсэн, хоёр хэлт Kubernetes аюулгүй байдлын posture платформ.**
Локал нэг команд → cluster дотор тасралтгүй үйлчилгээ → инженер, аудитор, CISO бүгдэд
зориулсан нэг dashboard, нэг аудитад бэлэн тайлан — **англи ба монгол** хэлээр.

TATAR-Kuber бол Kubernetes аюулгүй байдлын **нэгтгэх + canonical-control + эрсдэл + тайлангийн
давхарга**: залгаж болох scanner adapter-ууд нэг давхардалгүй, тайлбарлагдах эх сурвалжийг
тэжээнэ. Өөр нэг scanner биш — scanner бүрийг **нэг хэлээр ярьдаг болгодог давхарга**.

Зарчим: read-only эхэнд · scanner-агностик · тайлбарлагдах нь хар хайрцгаас дээр · анхнаасаа
хоёр хэлт · минимал supply chain · аудитын түвшний гаралт.

---

## v1.0.0 — Суурь ✅ (гарсан)

Orchestrator + canonical загвар + dedup + confidence + blind-shot + тайлбарлагдах эрсдэл;
4 scanner (Trivy · Kubescape · Checkov · Popeye); зэрэгцээ Live Mode B (бодит `kind` cluster дээр
CI-д батлагдсан); JSON / SARIF / HTML (хоёр хэлт); CI/CD gatekeeper + GitHub Action; brew / curl
/ Docker түгээлт; CI-д govulncheck + gosec.

---

## v1.0.1 / v1.0.2 — Шударга байдал ✅ (гарсан)

Сэдэв: **юу ч өгөөгүй scanner нь "юу ч олдсонгүй" гэж харагдах ёсгүй.**

v1.0.0-ийн бодит live run-ыг аудит хийхэд 11 finding бүгд зөвхөн Kubescape-ээс ирсэн нь
тогтоогдов — Trivy, Popeye хоёул танигдаж, хувилбар нь тайланд бичигдээд, чимээгүй юу ч
өгөөгүй. Зассаны дараа мөнөөх аудитын аргыг зураглалын registry дээр өөр дээр нь хэрэглэв.

- **`metadata.scanner_runs[]`** — scanner тус бүрийн төлөв / хугацаа / finding / зураглалгүй
  rule, тайланд *Scanner хамрах хүрээ* хүснэгтээр гарна. Graceful degradation чимээгүй биш болов.
- **Түүхий scanner гаралт** `<out>/raw/`-д нотолгоо болж хадгалагдана (`--raw-dir` хүлээж авдаг
  яг тэр бүтэц тул scan бүрийг дахин боловсруулж, аудит хийж болно).
- **Зураглалыг upstream-ийн тодорхойлолттой тулгасан аудит** — Popeye 10-аас 7 буруу,
  Kubescape 28-аас 6 (хоёр хос сольсон), Checkov 18-аас 2, Trivy 11-ээс 0. Бүгд зассан ба шинэ
  rule нэмэхэд утгыг батлахыг албадах тестээр бэхлэгдсэн.
- **Mode A батлагдсан** — cluster шаардахгүй шинэ
  [static-scan workflow](.github/workflows/static-scan.yml) бодит Checkov-ыг 7 хоног тутам
  ажиллуулна; real-cluster workflow одоо scanner **тус бүрийг** шалгана.
- **Curated severity дийлнэ** — линтерийн log-level нь control-ийн `default_severity`-г дарахаа
  болив; adapter нь зөвхөн scanner бодит аюулгүй байдлын үнэлгээ өгсөн үед severity тавина.
- **Pod → controller rollup** (v1.0.2) — Popeye нь Pod-ыг, Trivy/Kubescape нь түүний Deployment-ыг
  шалгадаг тул pod template-ийн нэг зөрчил хоёр удаа (replica тутамд бас нэг удаа) тоологдож байв.
  Одоо pod хэмжээний finding нь dedup-аас ӨМНӨ эзэмшигч controller руу зөөгдөнө. Cluster руу
  хандахгүй, таамаглахгүй: тухайн canonical control дээр ижил namespace-д controller хэмжээний
  finding аль хэдийн байх ёстой, мөн pod-ийн нэр нь тэр controller-ийн нэр дээр
  `rand.SafeEncodeString`-ийн эгшиггүй алфавитын дагавар нэмсэн байх ёстой — тиймээс
  `api-598c4dc6b8-ldjqq` нь `api` руу зөөгдөнө, `api-canary` зөөгдөхгүй. Зөөгдсөн pod нотолгоонд
  үлдэнэ, тоо нь `metadata.rollup`-д гарна, `--no-rollup`-аар болино.
- **Зөв байдлын засварууд** (v1.0.2) — namespace-ийн asset context token-оор тулгагдана
  (`non-production` нь production гэж үнэлэгдэхээ болив), blind-shot rule нь registry уншихад
  шалгагдана, юунд ч таараагүй suppression ба байхгүй control нэрлэсэн бодлогын rule мэдээлэгдэнэ,
  файлын зам агуулсан SARIF finding нь бодит file:line гаргана.

---

## v1.0.3 — Тренд ба үнэн гарал үүсэл ✅ (гарсан)

Сэдэв: **аудит бол нэг удаагийн ажил биш, мөн тайлан өөрийн гарал үүслээ худал хэлж болохгүй.**

- **Scan trending / diff** — `diff --old a.json --new b.json` нь хоёр scan-ыг тогтвортой
  finding ID-гаар тулгана: шинэ / зассан / дордсон / сайжирсан / хэвээр, severity тус бүрийн
  ба онооны зөрүү, CI-д `--fail-on-new <severity>`, text эсвэл JSON гаралт. Тоо буурсан нь
  үргэлж сайн мэдээ биш тул `metadata.scanner_runs`-ыг мөн тулгана: өмнө finding өгч байсан
  scanner одоо 0 өгвөл **ХАМРАХ ХҮРЭЭ БУУРСАН** гэж тэмдэглэнэ, "зассан" гэж уншигдахгүй.
  Итгэх боломжгүй харьцуулалтыг (өөр cluster, өөр горим, нэг тал нь `--no-rollup`) чимээгүй
  өнгөрөөхгүй, анхааруулга болгож хэлнэ.
- **Хэл scan-аас report руу шилжив** — `report --lang en|mn` нь нэг `scan-result.json`-оос аль
  ч хэлээр гаргана; хоёр дахь хэлийн төлөө scanner-уудыг дахин ажиллуулж, cluster руу дахин
  хандах шаардлагагүй болов. JSON, SARIF, HTML гурвуулд үйлчилнэ, эх файлыг хөндөхгүй тул
  `metadata.result_hash` хүчинтэй хэвээр, мөн registry-д байхгүй хэлийг чимээгүй англи руу
  унагахгүй, шууд хэлнэ.
- **`scan_mode` үнэнээ хэлдэг болов** — `--raw-dir` офлайн ingest нь өөрийгөө `remote` гэж
  зарлаж, хийгээгүй амьд кластерын scan-ыг хийсэн мэт харуулдаг байв. Одоо `offline` болсноор
  `diff`-ийн горим зөрүүгийн анхааруулга амьд scan ба дахин тоглуулсныг ялгадаг боллоо.
- **Хувилбар зөрөхөөс хамгаалах** — `metadata.tatar_version` нь release хэрэгслийн хүрдэггүй
  const-оос ирдэг тул нэг хувилбар хэлж, тайлан бүрт өөр хувилбар бичдэг binary гарах
  боломжтой байв. Одоо хоёр нь зөрвөл тест унана.
- **Өдөр тутмын scanner хамгаалалт** — амьд ба статик workflow долоо хоног тутмын оронд өдөр
  бүр ажиллана; суулгагчийн саатал бүхэл run-ыг унагахаа болив: суулгалт бүр дахин оролдоно,
  тэгсэн ч бүтэхгүй scanner нь `unavailable` гэж гарч, үлдсэн scan үргэлжилнэ.

---

## v1.0.4 — Байгаа байдлаа үнэн хэлэх ✅ (гарсан)

Сэдэв: **хэрэгсэл юу хийдэг, өөрийгөө юу гэж хэлдэг хоёрын зөрүүг хаах.**
Доорх зүйл бүр нь ажиллаж байгаа зүйлийг буруу тайлбарлаж байсан газар бөгөөд
аль нь ч улаан болоогүй.

- **`attest` — зарлагдсан цоорхойг одоо хаах боломжтой.** Ямар ч scanner шалгадаггүй
  хяналтуудад хүний гарын үсэгтэй шийдвэр: үндэслэл, нэр, мөн **заавал хугацаа**.
  `non-compliant` нь хяналтын severity-ийн түвшинд gate-ийг унагаана; хугацаа дууссан баталгаа
  нь дахин шалгагдаагүйд тооцогдож, `gate` нэрээр нь хэлнэ. Attestation нь тусдаа блокт
  амьдарна, `findings`-д хэзээ ч орохгүй — тиймээс `found_by` нь scanner хараагүй зүйлээ харсан
  гэж хэлэхгүй, мөн зөвхөн олдворыг хамардаг `result_hash` хүчинтэй хэвээр.
- **Аудитын deliverable** — `report --format audit` нь хуудаслагдсан, бие даасан, хоёр хэлт
  тайлан гаргана (хамрах хүрээ, арга зүй, юу ажиллаагүй, оноо ба түүний гарал, баталсан
  хяналтууд, хяналтаар бүлэглэсэн олдворууд); `--format pdf` нь яг тэр баримтыг машин дээр
  байгаа хөтөч эсвэл `wkhtmltopdf`-ээр хөрвүүлнэ, хөрвүүлэгч байхгүй бол хоосон файл гаргахын
  оронд **ил татгалзана**.
- **`top`** — дууссан scan-ийг хоёр талаас эрэмбэлнэ: workload-ууд severity-ийн нийлбэрээр,
  control-ууд тусч байгаа өөр resource-ийн тоогоор. Ихэвчлэн хоёр дахь хүснэгт нь чухал нь —
  гучин workload дээр унасан нэг control бол гучин засвар биш, НЭГ засвар. Зөвхөн уншина.
- **`confidence_reason`** — `confidence: HIGH` нь 70 ганц-scanner, 4 баталгаажсан, 1 эвристик
  олдворыг нэг үгэнд нийлүүлж байв. Одоо олдвор бүр алинд нь хамаарахаа хэлнэ.
- **Control-ийн тайлбар тайланд хүрдэг болов** — бүртгэлд 33 тайлбар бичээстэй байхад 75
  олдвороос 70 нь тайлбаргүй хэвлэгддэг байв. Одоо хоёр хэлээр, бас scanner-ийн өөрийнх нь
  бичсэн текстийг дарж бичихгүй.
- **Платформ тус бүрийн checksum** — нэг scanner-т нэг checksum нь linux/amd64 дээр зөв,
  бусад бүх платформ дээр зөрж, "эвдэрсэн татаж авалт" гэж уншигддаг байв. Одоо 12 pin,
  тус бүр нь release-ийн өөрийнх нь нийтэлсэн checksum файлаас уншигдсан.
- **Pin хоцрохыг харж байна** — 4-өөс 3 нь 12 хоногийн дотор хоцорсон атлаа хэн ч хэлээгүй.
  Өдөр тутмын ажил upstream-тэй тулгаж нэг issue нээлттэй барина; API-д хүрч чадаагүй
  шалгалт нь "цэгцтэй" гэж хэлэхгүй, унана.
- **Хамгийн бага эрх, үнэнээр** — санал болгож байсан ClusterRole нь Secret унших эрх гуйж,
  "утгыг нь уншихгүй" гэсэн тайлбартай байв. RBAC дээр энэ боломжгүй: `get`/`list` нь `data:`
  талбарыг бүхэлд нь буцаана. Эрхийг нь хассан.
- **Windows** — `update` нь ойлгомжгүй унахын оронд шалтгаанаа хэлж татгалздаг болов
  (каталогт Windows-ийн файл байхгүй), CI нь Windows дээр build, тест ажиллуулна.
  Арчилагчийн өөрийнх нь машин дээр хэзээ ч давдаггүй байсан баримтын шалгалт одоо давна.
- **Release бүрт SBOM**, схемийн хувилбарлалтын бодлого ба царцаасан `required` жагсаалт,
  adapter-ийн англи хэллэг, гаралтын файлын эрхийн чангалалт (scan-ийн үр дүн бол кластерын
  сул талуудын жагсаалт, нийтэд уншуулах өгөгдөл биш), мөн бүртгэл сүүлд хэзээ өөрчлөгдсөнөө
  худал хэлэхээ болив.
- **Эхний гадны хувь нэмэр** — [fg0x0](https://github.com/fg0x0)-оос 13 commit, мөн
  CONTRIBUTING нь өөрчлөлт юу нотлох ёстойг тодорхой бичив.

---

## v1.0.7 — Rule бүр шийдвэртэй болсон ✅ (2026-12-23-нд гарсан)

Сэдэв: **хэрэгсэл юуг хамардгаа хэлнэ, түүний доорх scanner өөрчлөгдөхөд хамрах хүрээ чимээгүй буурахаа больсон.**

- **Зураглагдаагүй rule build-ийг унагана** — `schema/unmapped-baseline.json` нь зориуд орхисон rule-уудыг
  шалтгаантай нь жагсаана; өөр аль ч зураглагдаагүй rule `go test` болон өдөр бүрийн scan-ийг унагана.
- **Найман rule шийдвэртэй болсон** — Checkov-ийн долоон rule ба Popeye `POP-104` зураглагдсан (demo
  корпус хоёр finding нэмнэ, Lab корпус 69 → 71, оноо болон одоо байгаа ID өөрчлөгдөхгүй); `POP-105`,
  `POP-307` нь шалтгаантай нь жагсаалтад орсон.
- **`doctor --controls`** ба хэмжсэн README "Тоо баримт" хэсэг; хоёуланг нь тест `docs/coverage.md`-тэй холбоно.
- **Юу суулгадаг, хаана ажилладгаа хэлдэг README** — суулгах зам release-д пиннэгдсэн, Windows тодорхой,
  scanner-уудын сүлжээний зан үйл бичигдсэн, хэл бүрт нэг файл.
- **Trivy 0.77.0 пиннэгдсэн** (issue #15) — checksum-ыг release-ийн өөрийн файлаас уншсан, хоёр архивыг
  татаж тулгасан, 0.76.1-тэй ижил 20 rule, CI-ийн `update` ажиллалт суулгаж шалгасан.
- **Долоон хамаарлын шинэчлэлийг гараар оруулсан**; эдгээртэй анх ажилласан release энэ байсан
  (goreleaser-action 7, docker/login-action 4, syft 0.24.3, golang 1.27 builder) бөгөөд амжилттай болсон.
- **`authorship` шалгалт ба тодорхой үр дүнтэй `TestRun_Concurrent`.**

---

## v1.0.6 — Итгэдэг зүйлээ шалгах ✅ (гарсан)

Сэдэв: **хэрэгслийн өөрийн оролт, програм, нотолгоог кластерт хэрэглэдэг стандартаараа шалгах.**

- **Gate өөрт өгсөн файлаа шалгана** — result hash, тоо, оноог дахин бодно; өөртэйгөө зөрсөн файлаас
  татгалзана. Тууштай байдлын шалгалт, гарын үсэг биш.
- **Scanner бол итгэлгүй програм** — тайлан аль binary ажилласан, түүний SHA-256-г бичнэ; `update` шалгасны
  дараа өөрчлөгдсөн binary ажиллахгүй; forge credential дамжихгүй; Kubescape, Popeye-ийн сүлжээний
  зан төлвийг таамаглалгүй хэмжсэн.
- **Нотолгоо битүүмжлэгдсэн** — `raw/SHA256SUMS`, `--raw-dir` таарахгүй хавтсыг татгалзана.
- **Оролтын хязгаар, fuzz тест, тайланд Content-Security-Policy**, мөн action, суурь image бүр пиннэгдсэн,
  CI scanner-уудыг `update`-ээр суулгадаг supply chain.

---

## v1.0.5 — Бусдаас шаарддагаа өөртөө хэрэглэх ✅ (гарсан)

Сэдэв: **кластерт тавьдаг шаардлага бүрээ хэрэгслийн өөрийнх нь зам дээр хэрэгжүүлэх.**

- **`update` суулгасан scanner-ийг `doctor` олдоггүй байв** — `update` нь binary-г хавтас
  дотор үлдээдэг, харин resolver тэнд файл хайж, хавтсыг голдог байв. Түүний суулгасан scanner
  бүр `doctor`-т ч, амьд scan-д ч харагдахгүй, аль аль нь алдаа өгөхгүй байсан.
- **Регрессийн тор барих ёстой талдаа шилжив** — Lab корпус одоо энэ repo-гийн CI дотор push
  бүр дээр ажиллаж, scanner бүр хувь нэмэр оруулсан эсэхийг шаардана — тоонд тулгуурласан
  `verify-lab` үүнийг хардаггүй.
- **Pin нь одоо CI-ийн шалгадаг зүйл боллоо** — өдөр тутмын workflow-ууд latest-ийг зориуд
  суулгадаг; хоёр дахь job нь `tools.lock.yaml`-аас `tatar-kuber update`-ээр суулгаж,
  пиннэсэн trivy-ийн rule ID-ууд зурагдсан хэвээр эсэхийг шалгана. Тэр job эхний
  ажиллалтаараа `update` суулгасан scanner-ийг `doctor` олдоггүйг илрүүлэв.
- **Upstream-ийг бодитоор хөдөлдөг газарт нь харж байна** — pin хоцролт нь зөвхөн minor/major
  зөрүү эсвэл 90 хоногоос хуучирсан үед дохио өгнө; kubescape-ийн дүрмийн УТГА нь нийтлэгдсэн
  сантай өдөр бүр тулгагдана, учир нь kubescape дүрмээ татдаг бөгөөд тэдгээр нь хувилбар
  солигдолгүйгээр өөрчлөгддөг.
- **Release-ийн бүрэн бүтэн байдал** — гуравдагч этгээдийн Action-ууд commit SHA-гаар
  пиннэгдэж, Dependabot тэднийг хянагдсан хэвээр барина; тайлангийн файл `0600`-аар
  бичигдэнэ, зөвхөн `scan-result.json` биш.

---

## v1.0.7-ийн дараа — хүлээж буй, хойшилсон, татгалзсан ("Хийсэн" доорх жагсаалт нь v1.0.7-д гарсан зүйл)

**v1.0.6-ийн дараа хийж, v1.0.7-д гарсан**

- **README хоёр файлд** — `README.md` (англи), `README.mn.md` (монгол), хоёулангийн дээд талд
  "English · Монгол" мөртэй. Тест хоёр файлыг хоёуланг уншина: хэл сонгох мөр байх, флаг ба
  гарчиг таарах, release badge, build жишээ, статусын мөр, багцын тоо файл бүрт зөв байх.
- **7 хамаарлын шинэчлэлийг гараар оруулж, pull request-үүдийг хаасан** (`98aba5a`) — checkout 7.0.1,
  upload-artifact 7.0.2, goreleaser-action 7.3.0, docker/login-action 4.8.0, syft 0.24.3, builder image
  golang 1.27, distroless digest. Action бүрийн SHA-г release tag-ийнхаа заасан commit-тай тулгасан.
  Maintainer-ийн нэг commit тул түүхэнд bot commit байхгүй, Contributors жагсаалт өөрчлөгдөөгүй. CI,
  static-scan, real-cluster, Pages, Release notes ногоон ажилласан; `release.yml` (goreleaser-action 7,
  docker/login-action 4, syft) болон golang 1.27 builder-ийг дараагийн release л шалгана, тиймээс
  дараагийн release тэдний тест болно.
- **Module Overview** — `tatar-kuber doctor --controls` нь control-ууд, scanner бүрийн хамрах хүрээ
  (control ба rule), ямар ч scanner шалгадаггүй control-ыг англи, монгол хэлээр, scanner эсвэл cluster
  шаардахгүйгээр хэвлэнэ. `Registry.Coverage()`-г ашигладаг, `TestCoverageMatchesDoc` үүнийг
  `docs/coverage.md`-тэй тулгана.
- **README: "Тоо баримт" хэсэг ба холбоосын мөр** — хүснэгтэд control-ууд, scanner бүрт зураглагдсан
  rule, demo өгөгдлийн тоонууд (112 мэдээлсэн → тайланд 77, 25 control хүрсэн, нэгээс олон scanner
  олсон 4 finding, эрсдэл 19 / Critical) тус бүр дахин гаргах командтай байна.
  `TestREADMENumbersMatchTheirSources` мөр бүрийг `docs/coverage.md`, `testdata/golden/demo.json`-тай
  тулгана. Lab-ийн тоог зориуд хуулаагүй: тэд Lab репод байдаг, тэгээд хамт өөрчлөгддөг (энэ сард
  69 → 71), энд ямар ч тест хуулбарыг үнэнд нь барьж чадахгүй.
- **Суулгах замууд пиннэгдсэн** — README нь release-ийн `install.sh`-г tag-аар татаж SHA-256-г нь
  бичсэн, binary-г `VERSION=v…`-ээр ажиллуулдаг, `:latest`-ийн оронд image tag `1.0.6`,
  `go install …@v1.0.6` ашигладаг; `TestREADMEInstallIsPinned` аль нэг нь хуучин release нэрлэвэл,
  hash `install.sh`-тай таарахаа болих юм уу `:latest`, `@latest`, `/master/install.sh` эргэж ирвэл унана.
  `install.sh`-ийн толгойн тайлбар `master` гэсэн хэвээр: үүнийг засвал README-д бичсэн сүүлийн
  release-ийн hash өөрчлөгдөх тул дараагийн release хүртэл хүлээнэ.
- **Windows README-д бичигдсэн** — release бүрд `.zip`, CI тэнд build ба test хийдэг, `install.sh`
  болон `update` ажиллахгүй, scanner-ийг гараар суулгана, checksum пин тэднийг хамаарахгүй.
- **Scanner-уудын сүлжээний зан төлөв** — README-д догол мөр, `docs/security.md`-д Trivy-ийг
  **хэмжээгүй**, live scan яагаад интернет шаардахыг, `TRIVY_SKIP_DB_UPDATE=true` + дүүрсэн кэш
  туршаагүйг бичсэн. Нээлттэй: Trivy-ийн хаягийг Kubescape-ийг хэмжсэн аргаар хэмжих, жинхэнэ
  offline унтраалга (доорх 9).
- **kind-ийн тохиргоог нэг удаа дахин оролддог** — эхний оролдлого унавал (`kubectl` татах түр алдаа)
  `real-cluster` түр хүлээгээд `helm/kind-action`-ыг дахин ажиллуулж, дараа нь `kubectl` ба cluster-ийг
  ойлгомжтой мессежтэй шалгана. Унасан run-аар хараахан батлагдаагүй, зөвхөн ногоон run-аар.
- **Зураглаагүй rule-ын gate live run дээр ажиллаж, зөв байсан** — гараар эхлүүлсэн `real-cluster` run
  өмнөх run-д харагдаагүй Popeye-ийн 3 rule дээр унасан (нэг commit push-ээр эхэлсэн run-д ногоон байсан,
  тэгэхээр rule-ын олонлог run бүрд өөр). Шийдвэр бүр шалтгаантай: `POP-104` "No readiness probe"-г
  `TATAR-OPS-001`-д зураглав (v1.0.7-ийн release notes-д оруулах behaviour change; demo, Lab өгөгдөлд
  ийм finding байхгүй тул committed тоо хөдөлсөнгүй); `POP-105` "port# оронд нэртэй port" нь хэв маягийн
  зөвлөмж, `POP-307` "байхгүй ServiceAccount" нь ServiceAccount нь байгаа kind-ийн system pod-д
  мэдээлэгдсэн тул хоёул шалтгаантайгаа `schema/unmapped-baseline.json`-д орсон. Нээлттэй: `POP-307` kind
  дээр яагаад худал дохио өгдөг, Popeye-ийн rule-ын олонлог run хооронд яагаад өөр байдгийг тогтоох.
- **Зохиогч бол хүн** — `scripts/check-authorship.py` болон CI-ийн `authorship` job нь bot, AI
  хэрэгсэл, компанийн нэр author, co-author, contributor болбол унана (`TestCheckAuthorshipScript`).
- **Зураглаагүй rule build унагадаг боллоо** — `schema/unmapped-baseline.json` нь зориуд
  зураглаагүй rule-уудыг шалтгаантай нь жагсаана; зураглаагүй мөртөө жагсаалтад ч байхгүй rule
  `go test` болон өдөр бүрийн `static-scan` / `real-cluster` workflow-г унагана
  (`scripts/check-unmapped.py`).
- **Checkov-ийн 7 rule зураглагдсан** (v1.0.7-д гарсан, зан төлөвийн өөрчлөлт) —
  `CKV_K8S_30` → `TATAR-CON-008`, `CKV_K8S_42` → `TATAR-RBAC-005`, `CKV2_K8S_1…5` → `TATAR-RBAC-003`.
  Гарчиг бүрийг Checkov-ийн бодит гаралтаас уншсан. Demo corpus дээр `clusterrolebinding/too-powerful-binding`
  дээр 2 finding нэмэгдэнэ (RBAC-003, RBAC-005); оноо болон одоо байгаа finding бүрийн ID өөрчлөгдөөгүй.
  Release note-д заавал бичнэ.

**Хүлээж буй, v1.0.7-ийн дараа**

1. **Нээлттэй issue #15** — Trivy-ийн хэсэг хийгдсэн (v1.0.7-д 0.77.0 пиннэгдсэн). Checkov (3.4.15), Kubescape
   (4.0.21) нь шалгагдсан хувилбараас patch-аар өмнө хэвээр; drift workflow issue-г шинэчилсээр байна.
   Kubescape-ийн pin Trivy-тэй адил зөөгдөнө: өөрийн файлаас checksum, дараа нь rule шалгалт.
2. **Release signing ба provenance (cosign)** — maintainer хойшлуулсан. Шинэ action-уудтай release
   ажилласан тул одоо турших pipeline бий болсон.
3. **Module Overview** — ✅ v1.0.7-д гарсан.
4. **OpenSSF Scorecard** — API token шаардсан шалгуурыг maintainer өөрөө, дараа нь ажиллуулна.
5. **Tatar-Triage-тай харьцуулалт** — дараа нь; `CHANGELOG.md`, `CONTRIBUTORS.md`, workflow-уудыг зөв
   харьцуулахад local clone хэрэгтэй.
6. **Dependabot-ийн эрх** — `open-pull-requests-limit`-ийг багасгах, эсвэл release-ийн замын
   package-уудыг `dependabot.yml`-аас хасах эсэх.
7. **Жижиг үлдэгдэл** — `install.sh`-ийн толгойн тайлбар `master` хэвээр (засахад README-ийн дурдсан
   hash өөрчлөгдөх тул release-тэй хамт, README-тэй зэрэг); Windows scanner asset каталогт байхгүй тул
   тэнд `update` ажиллахгүй; `POP-307` kind дээр яагаад худал дохио өгдөг, Popeye-ийн rule-ын олонлог
   run хооронд яагаад өөр байдаг; Trivy-ийн сүлжээний хаягийг хэмжээгүй хэвээр.

**Хойшилсон**

- **Image-ийн signature шалгалт** — шалгаж буй cluster дахь cosign гарын үсэггүй image-ийг
  тэмдэглэх. Бодит дутагдал (`TATAR-IMG-004` зөвхөн зөвшөөрөөгүй registry-г барьдаг), гэхдээ ажил нь
  5 дахь scanner-ийн хэмжээтэй: pin хийсэн хэрэгсэл, adapter, image олох, registry бичлэг, хоёр
  хэлний баримт, CI. Доорх "5 дахь scanner adapter"-тай хамт хийнэ.

**Татгалзсан, шалтгаантай**

- **Image доторх web shell signature** — `eval(`, `<%` гэх мэт загвар жирийн framework, admin
  panel дээр ч таардаг, signature-ийг байнга шинэчилнэ. Энэ бол malware илрүүлэлт, posture биш.
- **Pod-оос гарах command-and-control траффик (мессежийн API) илрүүлэх** — runtime траффик
  шалгах ажил, Falco/Tetragon-ийнх (харах: [`docs/scope.md`](docs/scope.md)). Posture тал нь
  `TATAR-NET-001`, `TATAR-NET-002`-оор аль хэдийн хаагдсан.
- **`--non-interactive` флаг** — CLI-д унтраах prompt байхгүй.
- **README-ийн лого, "Why" bullet, өрсөлдөгчтэй харьцуулалт** — гоёл, эсвэл нэг бүрчлэн
  баталгаажуулах шаардлагатай мэдэгдэл. Дахин авч үзэж болно.

---

## Гадны шүүмжээс (2026 оны 12-р сар) — юу нь үнэн болох нь батлагдсан

Шүүмжлэгч репог бүтнээр нь уншиж арван дөрвөн санаа бичсэн. Тус бүрийг кодтой тулгасан. Үнэн нь
засахаар энд жагсав; үнэн биш нь шалтгаантай жагсав.

**Тэр дор нь засав**

- **Лицензийн зөрүү** — энэ файлд "MIT" гэж байсан бол `LICENSE`, README хоёр Apache-2.0. Хоёр
  хэлэнд засав.

**Үнэн, хийх (санал болгож буй дараалал)**

1. **Dedup түлхүүр хэт бүдүүн** — `control | resource | namespace` тул нэг Pod-ын хоёр container
   хоёулаа root байвал нэг finding болдог. Түлхүүрт container (эсвэл path / file:line) нэмж, Pod →
   controller rollup-ийг хэвээр үлдээнэ.
2. **Kubescape-ийн дүрэм scan хийх үедээ татагддаг** тул binary-г пиннэх нь шалгах зүйлийг
   пиннэхгүй. Дүрмийн санг нэг удаа татаж, hash хийж, `tools.lock.yaml`-д бичиж, `--rules-dir`
   төрлийн сонголтоор ашиглана. `scripts/check-kubescape-rules.py`-г нэрээс severity, параметр хүртэл
   өргөтгөнө.
3. **Cosign бол stub** (`NoSignatureVerifier` юу ч шалгахгүй). `unverified` төлөв нь консолд
   биш, гаралтад бичигдэх ёстой. Дээрх release-signing ажилтай нэг.
4. **Upstream rule өөрчлөлт** — ✅ хийгдсэн. `schema/unmapped-baseline.json`-д (шалтгаантай)
   бүртгээгүй, зураглаагүй rule гарвал `go test` болон өдөр бүрийн `static-scan` / `real-cluster`
   workflow унана (`scripts/check-unmapped.py`). Нээлттэй үлдсэн нь: scanner бүрийн rule ID-ийн
   snapshot-ийг lock-д хадгалах.
5. **Эрсдэлийн multiplier-ууд гараар сонгосон** (`1.2 / 1.0 / 0.8`, production `1.5`, internet-д
   нээлттэй `1.5`, LOW cap `10`), калибровк хийгээгүй. Lab corpus дээр калибровк хийж,
   `.tatar-kuber.yaml`-аас тохируулдаг болгож, heuristic control-уудыг оноогоос тусад нь харуулна.
6. **`verify-lab` тоолдог, хамааруулдаггүй** — нэг scanner control алдахад нөгөө нь хаасан бол
   харагдахгүй. Scanner бүрийн хүлээгдэх хувь нэмрийг бичиж шалгана. Corpus-ийн формат
   `tatar-kuber-lab` репод хамаарна.
7. **Windows-ийн тухай README-д огт байхгүй** — ✅ хийгдсэн (дээрхийг үз). Каталогт Windows scanner
   asset нэмэх нь нээлттэй хэвээр, нэмбэл `update` тэнд ажиллана.
8. **Суулгах замууд хөдөлдөг зорилт ашиглаж байна** — ✅ хийгдсэн (дээрхийг үз).
9. **`--offline` байхгүй, Trivy DB-ийн таталт баримтжаагүй** — README-ийн мөр, `docs/security.md`-ийн
   догол мөр хийгдсэн. Нээлттэй: Trivy-ийн хаягийг хэмжих, дараа нь урьдчилан татсан кэш ашигладаг
   жинхэнэ `--offline` флаг (Trivy-ийн өөрийн унтраалга бий; манай хэрэгсэл тэдгээрийг хараахан жолооддоггүй).
10. **Энэ roadmap төсөлдөө хэт том** — 48 KB, дотор нь operator, dashboard, multi-cluster, MCP
    server. "Next 6 months" (доор) ба "Vision" гэж хуваагаад, Vision-ийг release гэж дугаарлахаа
    болино.
11. **Control-ийн тоо** — 33 control нь CIS benchmark-тай харьцуулахад бага. Control бүрийн CIS
    лавлагаа аль хэдийн бий (registry-д 21); дутуу нь шалгалт, тиймээс kube-bench adapter нь
    5 дахь scanner-ийн жагсаалтын тэргүүнд, CIS зураглал нь v2-ыг хүлээлгүй Release 2-ын эхэнд.
12. **Engineering баримтууд Word-ээс эхэлдэг** — `.md` хуулбар байгаа бөгөөд шалгагддаг, гэхдээ
    `.md`-д хийсэн засварыг Word-д дахин хийх ёстой. Markdown-ыг эх, Word-ыг export болгоно
    (pandoc).
13. **Ганц maintainer** — `good first issue` шошготой 5-10 ажил (жишээ нь `doctor --controls`,
    control-ийн монгол текст шалгах, docx/md ажил) нэмж, OpenSSF Scorecard-ыг ажиллуулна.

**Үнэн биш**

- "Nothing leaves the machine" — README ингэж хэлээгүй, `docs/security.md` scanner бүрийн хандах
  хаягийг жагсаасан. Бодит дутагдал нь 9-р зүйл.

**Бага: `real-cluster` дахь тогтворгүй алхам**

- 2026-12-15-ны ажиллалт унасан нь `helm/kind-action` `kubectl` татахад binary-ийн оронд татах серверийн
  XML алдааны хуудас ирсэнтэй холбоотой (`kubectl: line 1: syntax error`); дараагийн ажиллалтууд
  амжилттай. `kind`-ийг action checksum-аар шалгадаг, `kubectl`-ийг шалгадаггүй. Хувилбар: алхмыг
  дахин оролдох, эсвэл дараа нь `kubectl version --client` шалгаж тодорхой алдаагаар унагах.
  ✅ Хоёулаа орсон: action-ыг түр хүлээгээд нэг удаа дахин ажиллуулж, `kubectl`-ийг шалгадаг.
- `TestRun_Concurrent` (`internal/orchestrator`) adapter-ууд зэрэг ажилласныг хананы цагаар (400 мс-ээс
  бага) шалгадаг. Бүх багц зэрэг тестлэхэд 411 мс гарч унасан, ганцаараа ажиллуулахад үргэлж өнгөрдөг.
  Тогтсон хугацаанд биш, хуурамч adapter-уудын эхлэх/дуусах цагийн давхцлаар шалгадаг болгоно.
  ✅ v1.0.7-д засагдсан: дөрвөн хуурамч adapter `Scan` дотор бие биеэ хүлээдэг тул тест машины
  ачаалалд хамаарахгүй.

**Next 6 months (товч жагсаалт)**

kube-bench adapter · container түвшний dedup · Kubescape-ийн дүрмийг пиннэх · гаралтад `unverified`
гарах cosign · CIS зураглал · калибровк хийсэн эрсдэлийн multiplier.

---

## Release 2 (v2.0) — Гүн ба аудитын deliverable 🎯

Сэдэв: **аудиторын гар татдаг багаж болгох.**

- **Аудит тайлан: compliance хэсэг** — хуудаслагдсан хоёр хэлт тайлан ба түүний PDF нь
  v1.0.4-т гарсан (`report --format audit|pdf`). Түүнд дутуу байгаа зүйл бол дараагийн мөрөнд
  бичсэн compliance харагдац.
- **Compliance mapping** — canonical control-уудыг **CIS Kubernetes Benchmark, NSA/CISA,
  ISO/IEC 27001 Annex A, MITRE ATT&CK for Containers**-т зурах; тайланд compliance хэсэг нэмэх
  ("X% нийцсэн, эдгээр цоорхой").
- **Trivy-д объект танидаг Mode A** — `trivy config` манифест дээр ажилладаг ч K8s объектын
  нэрийг өгдөггүй (зөвхөн файл:мөр ба 5 хэлбэртэй проз мессеж), тиймээс файлын хэмжээнд
  тайлагнавал нэг файл дахь хэд хэдэн ижил зөрчил нэг finding болж нийлнэ. Манифестыг парслах
  шаардлагатай.
- **Зураглалын хийдлүүд** (v1.0.2 аудитаар илэрсэн, тайлан бүрт ил): `TATAR-NET-004`-д ямар ч
  scanner rule зурагдаагүй (v1.0.4-өөс `attest`-ээр хааж болно, гэхдээ scanner шалгадаггүй); тохирох control байхгүйн улмаас зориудаар зураглаагүй — Trivy
  `KSV-0020/0021`, `KSV-0110`; Kubescape `C-0079`, `C-0055`, `C-0054`; Checkov `CKV_K8S_40`,
  `CKV_K8S_21`, `CKV_K8S_18`, `CKV_K8S_43` (digest), `CKV_K8S_27` (docker socket — тусдаа
  critical control болох ёстой).
- **Control хамрах хүрээг өргөтгөх** — canonical registry-г одоогийнхоос хамаагүй нэмэгдүүлэх;
  scanner тус бүрийн rule mapping-ийг өргөжүүлэх.
- **5 дахь scanner adapter** — "залгаж болно" гэдгийг батлаж, хамрах хүрээг гүнзгийрүүлэх
  (нэр дэвшигч: CIS node-д kube-bench, эсвэл kubeaudit, Terrascan). Нэг цэвэр adapter = нэг PR.
- **Waiver/suppression боловсронгуй** — илүү баялаг `.tatar-kuber.yaml`, хугацаатай waiver +
  аудитын мөр, багийн baseline.
- **README: хэмжсэн "Тоо баримт" хэсэг ба холбоосын мөр** — ✅ v1.0.7-д хийгдсэн.

---

## Release 3 (v3.0) — Тасралтгүй ба платформ 🚀

Сэдэв: **point-in-time CLI-аас амьд posture үйлчилгээ рүү.**

- **Тасралтгүй горим / cluster доторх operator** — товлосон scan (CronJob эсвэл хөнгөн operator),
  түүх хадгалах; өөрөө шинэчлэгддэг posture.
- **Веб dashboard** — trend график, олон namespace, хоёр хэлт харагдацтай served HTML; эхлээд
  статик, дараа нь served UI.
- **Олдворын амьдралын мөчлөг + persistence** — OPEN → ACKNOWLEDGED → FIXED → VERIFIED (схемд
  аль хэдийн тодорхойлсон), scan хооронд хөтлөх.
- **Олон cluster нэгтгэл** — олон cluster/орчны нэг posture харагдац.
- **Мэдэгдэл ба интеграци** — шинэ-critical/регресст Slack / Teams / имэйл; Jira / DefectDojo руу
  export; webhook.
- **Багийн боломжууд** — байгууллагын бодлого, RBAC, аудит лог.
- **MCP сервер (эхлээд зөвхөн уншдаг)** — posture-ыг туслах программ дуудаж болох tool болгон гаргана:
  инженер "өнгөрсөн долоо хоногоос юу өөрчлөгдсөн бэ", "энэ яагаад CRITICAL вэ" гэж энгийн хэлээр
  асууна. TATAR-Kuber үүнд ер бусын сайн тохирно: "яагаад" гэсэн асуултын хариу нь аль хэдийн
  машин уншигдах хэлбэртэй (`canonical_control`, `found_by`, `confidence`, `risk_factors`,
  `attack`) тул загвар таамаглахын оронд УНШИНА. Эхнээс нь тогтоосон хязгаарлалт:
  - **Эхлээд зөвхөн уншдаг.** Байгаа `scan-result.json`-ыг задлах tool-ууд (`top_risks`,
    `findings(filter)`, `explain(id)`, `diff`) эхэлнэ — хурдан, credential-гүй, эрсдэлгүй. Амьд
    `scan` нь kubeconfig барьж, хэдэн минут ажилладаг тул хамгийн сүүлд, тодорхой
    баталгаажуулалтын ард; kubeconfig-ийг өөрийг нь хэзээ ч буцаахгүй.
  - **Хураангуйл, бүхлээр нь бүү өг.** 300 finding-тэй үр дүн загварын контекстийг дүүргэнэ. Tool
    бүр шүүх эсвэл нэгтгэх ёстой; аль нь ч бүтэн файлыг буцаахгүй.
  - **Finding бол өгөгдөл, заавар БИШ.** Image нэр, annotation, secret-ийн таарал, scanner-ийн
    мессеж нь халдагчийн нөлөөлж болох текст. Сервер тэдгээрийг итгэмжлэгдээгүй агуулга гэж
    тэмдэглэнэ — аюулгүй байдлын хэрэгсэл өөрөө туслах руу орох инъекцийн гарц болох ёсгүй.
  - Дараалал: v2-ын ДАРАА. MCP бол түгээх суваг, ялгарах давуу тал биш — давуу тал нь зураглалын
    нарийвчлал. Итгэлтэйгээр БУРУУ хариулдаг "холбогдсон" хэрэгсэл бол холбоогүй байснаас дор.

---

## v3-аас цааш — зоригтой алсын хараа

- **Нээлттэй эхийн KSPM давхарга** — K8s аюулгүй байдлын scanner-уудыг нэг canonical,
  тайлбарлагдах, хоёр хэлт posture болгон нэгтгэдэг de-facto нээлттэй давхарга. Release бүр
  үнэгүй, Apache-2.0 лицензтэй.
- **Compliance-as-evidence** — scan-аас шууд ISO 27001 / CIS / зохицуулалтын **нотолгооны багц**
  (хоёр хэлт) гаргах — scan-ыг аудитын баримт болгох.
- **Kubernetes-ээс цааш** — canonical загварыг cloud posture (CSPM), IaC руу өргөтгөх, "олон
  scanner → нэг үнэн" гэсэн зарчмаа хадгалан.
- **Adapter экосистем** — олон нийт scanner нэмэх adapter SDK; TATAR-Kuber ганц багаж биш,
  **нэгтгэлийн стандарт** болно.

Зоригтой бай: эцсийн төлөв бол платформ, 5 дахь (эсвэл 15 дахь) scanner бол зүгээр нэг adapter.
