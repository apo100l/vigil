# vigil

Local-first application security scanner. Two halves that compose:

1. **`vigil` CLI** (Python, deterministic) — scrubs secrets across git history, runs a suite of OSS
   scanners in Docker, and emits a normalized findings bundle + SARIF + a Markdown report. Runs anywhere,
   including CI, with no LLM.
2. **`vigil-review` Claude Code workflow** (LLM) — reads the bundle and runs a coverage-led review:
   hunting → adversarial triage → independent validation → a human-readable report with **real,
   reproducible exploitation steps** per confirmed finding.

Everything runs against a **secret-scrubbed clone**. The deterministic half sends neither code nor the
dependency list off the machine (scanners only *download* public databases), and the LLM half is restricted
to local files only (no MCP, no network, no live probing).

> Design note: vigil is a clean-room reimplementation. It reuses general security ideas and takes
> methodology inspiration from the OWASP Top 10 and Cloudflare's open
> [`security-audit-skill`](https://github.com/cloudflare/security-audit-skill) (MIT), but ships its own
> code, prompts and schemas.

## Install

```bash
pipx install git-filter-repo              # or: pip install git-filter-repo
pip install git+https://github.com/apo100l/vigil.git
# Distribution name is `vigil-scan` (plain `vigil` on PyPI is an unrelated package — don't `pip install vigil`).
# The command and the import package are still `vigil`.
# Docker (Docker Desktop / Colima / OrbStack) must be running.
```

Then copy the config and set at least a blocklist:

```bash
mkdir -p ~/.config/vigil
cp "$(python -c 'import vigil,os;print(os.path.dirname(vigil.__file__))')/../../profiles/config.example.toml" ~/.config/vigil/config.toml
# edit ~/.config/vigil/config.toml
```

## Usage

```bash
vigil check .                 # preconditions (Docker, git-filter-repo, blocklist)
vigil scan  .                 # scrub + scan; writes ./.vigil-out/{findings.json,vigil.sarif,report.md}
vigil scan  . --offline       # semgrep: bundled rules only (incl. vigil's LLM/AI rules), no downloads
vigil tools                   # list tools and image status
vigil dast  https://dev.host  # DAST — only against hosts in [dast].allowed_hosts
vigil dast  https://dev.host --endpoints .vigil-out/endpoints.json [--active]   # grey-box, review-seeded
vigil validate                # replay the review's PoCs against the app in an isolated sandbox
vigil report .vigil-out/findings.json   # re-render the Markdown report
vigil intel update            # download exploit-intel feeds + offline OSV DB (daily/weekly; ~330 MB first time)
vigil intel lookup CVE-2021-44228
```

### Sandbox validation (`vigil validate`)

The `vigil-review` workflow writes, next to the bundle, `pocs.json` (each confirmed finding's PoC as declarative
HTTP steps with expectations) and `endpoints.json` (routes found in recon). `vigil validate` then:

1. builds the app image from the **sanitized clone** (`[sandbox].dockerfile`, default `Dockerfile`);
2. runs it on a fresh `docker network create --internal` network — **no route to the internet, LAN or host** —
   with capabilities dropped, `no-new-privileges`, pid/memory/CPU limits and no mounts;
3. replays each PoC from a runner container on that network and marks it ✅ reproduced / ❌ not reproduced /
   ⚠️ error. PoCs are data, never code; the runner only talks to the app and its own **canary** listener
   (`{{CANARY}}`), which proves blind SSRF/RCE/XXE/JNDI callbacks;
4. removes the container, network and image; writes `.vigil-out/sandbox/validation.{md,json}`, `app.log`, `build.log`.

```toml
# .vigil.toml in the app repo — how the app runs (a repo may set only these keys)
[sandbox]
dockerfile = "Dockerfile"
port = 8080
health_path = "/health"
env  = { APP_ENV = "test" }
vars = { USER = "alice", PASSWORD = "test-only-pass" }   # seed accounts PoCs may use as {{USER}}/{{PASSWORD}}
```

### Grey-box DAST

`vigil dast` uses ZAP's Automation Framework: optional seed requests for the routes from `endpoints.json`
(GET/HEAD only unless `--unsafe-seed`; `/users/{id}` → `/users/1`; other hosts never), spider, passive scan, and
an **active** scan only with `--active`. An auth header from the user config is sent by ZAP and nuclei:

```toml
# ~/.config/vigil/config.toml
[dast.auth]
header = "Authorization"
value_env = "VIGIL_DAST_AUTH"     # export VIGIL_DAST_AUTH="Bearer <dev token>" — never stored in config
```

### Exploit intelligence

Dependency scanners say *which* known CVEs affect you; `vigil intel` says *which of them are actually being
exploited*. Each SCA finding (matched by CVE, incl. GHSA/PYSEC aliases) gets `extra.exploit`:

| Level | Source | Meaning |
|---|---|---|
| 🔥 `kev` | CISA Known Exploited Vulnerabilities | exploited in the wild (ransomware use flagged) |
| 💣 `weaponized` | Rapid7 Metasploit module metadata | a ready-to-run exploit module exists |
| ⚠️ `poc` | Exploit-DB, Metasploit auxiliary, CIRCL sightings | a public exploit / PoC is published |
| — | FIRST EPSS | probability of exploitation in the next 30 days (shown on every CVE) |

The report gets a **Fix first** table, SARIF results carry `exploit`/`epss` properties, and
`--fail-on-exploit kev|weaponized|poc` (or `[ci].fail_on_exploit`) fails CI on exploitable dependencies.
Feeds are downloaded **in full**, so nothing about your project is disclosed; matching is offline.
CIRCL Vulnerability-Lookup has no practical bulk dump, so it is queried per CVE and is **off by default**
(`[intel].circl = true` in the user config; a scanned repo cannot enable it). The `vigil-review` workflow
treats exploitable dependencies as priority leads and confirms them only by **reachability** in the code.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write          # SARIF upload
steps:
  - uses: actions/checkout@v7
    with: { fetch-depth: 0, persist-credentials: false }   # full history for the secret scrub
  - uses: apo100l/vigil@v0.2.0   # or pin the release's commit SHA
    with:
      fail-on: high               # critical | high | medium | low | never
      fail-on-exploit: kev        # never | kev | weaponized | poc
```

The action installs vigil, restores/updates the exploit-intel and offline OSV databases (cached between
runs), scans, uploads `vigil.sarif` to code scanning, writes the Markdown report to the job summary, and only
then fails the job if a threshold is hit. Inputs: `path`, `fail-on`, `fail-on-exploit`, `tools`, `config`
(trusted TOML), `semgrep-offline`, `upload-sarif`, `sarif-category`, `cache-databases`, `python-version`.
Outputs: `findings`, `critical`, `high`, `exploitable`, `threshold-exceeded`, `bundle`, `sarif`, `report`.
Full example: `ci/github-actions.yml`.

Without the action: `vigil scan . --fail-on high` exits non-zero on High/Critical; upload `vigil.sarif` yourself.

### LLM review (Claude Code)

```bash
mkdir -p ~/.claude/workflows ~/.claude/agents
ln -sf "$PWD/claude/workflows/vigil-review.js" ~/.claude/workflows/vigil-review.js
ln -sf "$PWD/claude/agents/vigil-reviewer.md"  ~/.claude/agents/vigil-reviewer.md
```

In the repo you scanned, ask Claude Code to "run workflow vigil-review". It reads `.vigil-out/findings.json`
and writes `vigil-review-<repo>-<lang>.md`.

## Tools

| Category | Tool | Notes |
|---|---|---|
| Secrets | gitleaks | working tree + full history (scrub) |
| Checklist | built-in | "obvious things" grep leads (eval, TLS-off, debug gates, CORS, committed keys…) |
| SAST | Semgrep | registry rulesets + vigil's own **LLM/AI-security** rules (`rules/semgrep/`) |
| Dataflow | CodeQL | opt-in; interprocedural taint source→sink (needs a license for private code) |
| SCA | osv-scanner, Trivy | dependency CVEs |
| SBOM | syft + grype | CycloneDX inventory + vuln match |
| IaC | Checkov, Trivy | Terraform/K8s/Helm/CloudFormation misconfig |
| Containers | Hadolint | Dockerfile lint |
| CI/CD | zizmor | GitHub Actions audit (injection, permissions, triggers) |
| DAST | nuclei, ZAP baseline | opt-in, allow-listed hosts only |

Dependency findings from osv, trivy and grype are **merged**: one finding per package + version + advisory,
clustered on shared single-vulnerability IDs (CVE / GHSA / PYSEC / GO / RUSTSEC…, incl. aliases; multi-CVE
vendor bulletins such as DSA/RHSA never link two CVEs). The merged finding (tool `deps`) keeps the highest
severity, all fixed versions and locations, and each source's own ID and severity in `extra.sources`; its
fingerprint ignores which scanners reported it, so it is stable across runs.

Images are public and pinned by digest (`config.py`); override them in the user config `[images]`. CodeQL and DAST are off by default.

## Added techniques (beyond the baseline scanners)

- **CodeQL interprocedural taint** — real source→sink paths the LLM reviewer verifies instead of tracing by hand.
- **LLM/AI-security Semgrep rules** — prompt-injection sinks, model output into `exec`/`eval`/shell, secrets in prompts.
- **IaC / container / CI / SBOM** — Checkov, Hadolint, zizmor, syft+grype.
- **DAST on an allow-listed DEV host** — nuclei + ZAP baseline, never against production.
- **Cloudflare-style review methodology** in the LLM workflow: candidate gate, sibling-equivalence, the
  sad-path matrix, impact-anchored severity with the "don't strengthen the effect" discriminator, a
  three-verdict model (confirmed / needs_validation / rejected), coverage ledger + critic, and independent
  adversarial verification.
- **Adversarial triage** (up to 3 rounds: triager → arbiter → reviewer) + sign-off + validation + PoC.

## Safety model

- **Secret scrub first.** No agent or scanner ever sees a live secret; history is rewritten to
  `VIGIL_REDACTED_*` placeholders and re-verified before analysis.
- **Blocklist.** `[guard].blocked` patterns (git remote / path / commit e-mail) make the scanner refuse a
  repository outright — a repo's own config can add blocks but never remove the user's.
- **Dependency list stays local.** osv-scanner runs `--offline` in a container with **no network** against
  per-ecosystem OSV dumps downloaded by `vigil intel update` (a fixed ecosystem list, not the project's);
  trivy runs with `--offline-scan` (no Maven Central lookups). Trade-off: Maven `pom.xml` projects without a
  lockfile lose *transitive* dependency resolution. `[scan].online_resolution = true` in the user config
  restores it — and sends package names/versions to api.osv.dev, api.deps.dev and Maven Central.
- **Untrusted repo config.** A scanned repo's `.vigil.toml` can only tighten the scan (add blocks, enable
  tools, add registry Semgrep packs / excludes, stricter `fail_on`, offline on). It can never choose Docker
  images, `work_dir` or local Semgrep rule paths, disable a tool or loosen `fail_on`; such keys are ignored
  with a warning. Those belong in the user config or an explicit `--config`.
- **DAST allowlist.** Active requests only reach hosts in the user-level `[dast].allowed_hosts`; a scanned
  repo cannot add a target.
- **No bind mounts.** Tools get inputs via `docker cp` into network-less containers, so a scan never
  silently reports "clean" because the Docker VM couldn't see the files.
- **Sandbox.** `vigil validate` is always an explicit command; the app runs on an internal Docker network with no
  egress, dropped capabilities and no mounts, built from the secret-scrubbed clone. A repo may describe how its app
  runs, never the build network or resource limits.
- **DAST credentials** come only from an env var named in the user config; they are redacted from tool notes and
  never written to the bundle or reports.
- **LLM isolation.** The review agent is tool-allowlisted (no MCP / no web) and is told never to execute
  code or probe a live endpoint; unprovable claims become `needs_validation`, not assertions.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e . pytest
pytest -q
```

## License

MIT (see LICENSE).
