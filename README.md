# HuntSeeker

A **standalone bug-hunting runner** — pure Python 3.12, standard library only, no Claude Code, no paid API key, no account.

> DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).

## What it does

HuntSeeker gives a CEH student / bug hunter a complete, offline workflow:

1. **`list`** — browse the skill library (22 skills, see below).
2. **`run`** — run deterministic checks against a target you own: security headers, cookie flags, server-version disclosure, reflected-input probe, open-redirect probe, error-page disclosure, plus pattern-database matching against the response body.
3. **`scaffold`** — create an engagement folder (`scope.md`, `recon/`, `findings/`, `evidence/`, `report/`).
4. **`validate`** — run every finding through a **7-Question Gate** before it may be reported.
5. **`report`** — render a Markdown report with severity summary, CWE, evidence and fix guidance.

Free local-model mode: with `--llm`, if Ollama is running on `127.0.0.1:11434` HuntSeeker asks it for a plain-language explanation of each finding. Ollama is **optional** — without it, the deterministic rules engine is the whole tool.

## How it improves on Claude-BugHunter

HuntSeeker is an original-code upgrade of the *idea* behind [Claude-BugHunter by elementalsouls](https://github.com/elementalsouls/Claude-BugHunter) (MIT, Python, 25,530 stars) — a Claude Code skill bundle for external bug hunting (85 skills, 16 slash commands, 681 disclosed-report patterns, `cbh` CLI, `hunt` scaffolder, 7-Question Gate). No code or skill text was copied from it; HuntSeeker was written from scratch. Credit and the original's MIT license are respected — see [LICENSE](#license--credit).

What the original lists as **deliberately out of scope**, HuntSeeker adds:

| Original: out of scope | HuntSeeker adds |
|---|---|
| Internal Active Directory attacks — BloodHound, Kerberoasting, ASREProast, DCSync, AD CS abuse | 5 AD / post-exploit skills framed as **detection & defense guidance and authorized-assessment checklists** (AD mapping, Kerberoasting detection, DCSync detection, privilege-escalation checklist, persistence checklist). No live attack tooling. |
| Post-exploit / persistence / lateral movement | The same AD bundle covers persistence and privilege-escalation checklists, with the detection (event IDs, Sysmon/auditd) written next to each item. |
| Claude Code only (skills + slash commands) | A **standalone runner CLI** (`huntseeker`) that works with no agent harness at all — pure stdlib. |
| Paid-model dependency (Claude) | **Free local-model mode**: deterministic rules engine by default; optional Ollama if present; never requires a paid API key. |
| 681 patterns, Claude-only | A smaller, original 30-pattern database (`patterns.json`) with CWE, severity and fix guidance that the runner actually matches against live responses. |

What HuntSeeker does **not** have (honest comparison): the original's 85 skills / 681 patterns, Burp MCP integration, HackerOne MCP, and 16 slash commands. HuntSeeker is a focused, offline, student-scale tool — 22 skills and 30 patterns, all of which genuinely run.

## Install

```bash
git clone <your-repo>          # repo to be created by Cyber as "HuntSeeker"
cd huntseeker
python3 --version              # needs Python 3.12+
```

No dependencies. No `pip install`. No API key.

## Usage

```bash
# List all skills, or filter by class
python3 huntseeker.py list
python3 huntseeker.py list --class ad

# Start the lab app (your own machine only), then run the checks against it
python3 lab_app.py                          # http://127.0.0.1:8765/
python3 huntseeker.py run --url http://127.0.0.1:8765/search --out findings.json
python3 huntseeker.py run --url http://127.0.0.1:8765/go --json
python3 huntseeker.py run --url http://127.0.0.1:8765/safe     # safe endpoint: clean

# Only some checks
python3 huntseeker.py run --url http://127.0.0.1:8765/ --checks headers,cookies

# Optional plain-language explanations from a local Ollama model (if running)
python3 huntseeker.py run --url http://127.0.0.1:8765/search --llm

# Scaffold an engagement folder
python3 huntseeker.py scaffold --name acme-2026-11 --target https://example.com

# Validate findings through the 7-Question Gate (exit 1 if any finding fails)
python3 huntseeker.py validate --file findings.json

# Render a report
python3 huntseeker.py report --file findings.json --target http://127.0.0.1:8765/ --out report.md
```

### The 7-Question Gate

A finding may only be reported when all seven answers are **yes**:

1. **Reproducible** — repeatable from a clean session?
2. **Real impact** — impact is real and on the accepted-impact list?
3. **In scope** — asset is authorized and in scope?
4. **Root cause** — do you know *why* it happens?
5. **Minimal PoC** — showable in the fewest steps?
6. **Severity justified** — honest, not inflated?
7. **Evidence clean** — PII redacted, no secrets included?

## Skill library (22 skills)

| ID | Skill | Class |
|---|---|---|
| HS-SK-01 | Bug-hunting methodology | methodology |
| HS-SK-02 | Web reconnaissance | recon |
| HS-SK-03 | Reflected & stored XSS | xss |
| HS-SK-04 | SQL injection | sqli |
| HS-SK-05 | Server-side request forgery (SSRF) | ssrf |
| HS-SK-06 | Insecure direct object references (IDOR) | idor |
| HS-SK-07 | Open redirect | open-redirect |
| HS-SK-08 | Cross-site request forgery (CSRF) | csrf |
| HS-SK-09 | Server-side template injection (SSTI) | ssti |
| HS-SK-10 | Local file inclusion / path traversal | lfi |
| HS-SK-11 | Unrestricted file upload | file-upload |
| HS-SK-12 | JWT weaknesses | jwt |
| HS-SK-13 | OAuth & SSO flaws | oauth |
| HS-SK-14 | GraphQL abuse | graphql |
| HS-SK-15 | CORS misconfiguration | cors |
| HS-SK-16 | AD mapping (BloodHound-style) — detection & defense | ad |
| HS-SK-17 | Kerberoasting detection | ad |
| HS-SK-18 | DCSync detection | ad |
| HS-SK-19 | Privilege-escalation checklist (authorized testing) | ad |
| HS-SK-20 | Persistence checklist (authorized testing) | ad |
| HS-SK-21 | Triage & the 7-Question Gate | validation |
| HS-SK-22 | Report writing | reporting |

Each skill file (`skills/HS-SK-NN.md`) has purpose, when to use, steps, validation and fix guidance. Regenerate them with `python3 gen_skills.py`.

## The lab app

`lab_app.py` is a stdlib `http.server` app (Flask was not installed, so no Flask dependency) on `http://127.0.0.1:8765/` with three intentional vulnerabilities, for proving the runner on your own machine:

- `/search?q=...` — reflected XSS (input echoed unescaped)
- `/go?url=...` — open redirect (302 to the raw parameter)
- `/set-cookie` — session cookie with no `HttpOnly` / `Secure` / `SameSite` flags
- `/safe?q=...` — safe endpoint (escaped output + security headers) — the runner reports it clean
- All other responses intentionally omit security headers, so the header check has something to find.

## Tests

```bash
python3 -m unittest discover -v
```

**35 tests, all passing** (skill loading, pattern matching, validation gate, report generation, scaffolding, live checks against the lab app on an ephemeral localhost port, CLI end-to-end, Ollama-optional behaviour). Tests run for real — see `test_huntseeker.py`.

## Remaining limits (honest)

- **Small coverage vs the original**: 22 skills / 30 patterns vs Claude-BugHunter's 85 skills / 681 patterns. Coverage is student-scale, not enterprise-scale.
- **Web-only deterministic checks**: the runner checks headers, cookies, reflection, redirects and error pages. It does not test SQLi, SSRF, IDOR, JWT or OAuth live — those skills are checklists/guidance, not automated probes.
- **AD skills are guidance, not tooling**: the AD bundle is detection/defense checklists (event IDs, audit steps, fixes). It does not collect AD data, does not run BloodHound/Impacket, and cannot be validated without a real, authorized AD lab — none was available for this build.
- **No Burp / HackerOne integration**: no proxy, no MCP, no platform reporting.
- **No live LLM tested**: the Ollama path is coded and unit-tested for graceful fallback, but no Ollama server was running in this environment, so the `--llm` explanation path was never exercised end-to-end.
- **Single-host, single-threaded**: the runner tests one URL at a time; no crawling, no authentication handling, no rate limiting of its own — keep probes gentle and in scope.
- **A clean run does not prove security**: the checks are a small deterministic set. "No findings" means "these checks found nothing", nothing more.
- **Lab app is stdlib, not Flask**: Flask was not installed in the build environment, so `lab_app.py` uses `http.server`. Behaviour is equivalent for the checks that run against it.

## License & credit

MIT — see `LICENSE`.

HuntSeeker is original code written for Jahanzaib Yousaf (Cyber). It is an upgrade of the *idea* behind **Claude-BugHunter by elementalsouls** — https://github.com/elementalsouls/Claude-BugHunter (MIT License, 25,530 stars) — a Claude Code skill bundle for bug hunting and external red-team work. No code or skill text from that project was copied. The original's work is not presented as Cyber's own.

## Files

```
huntseeker.py          CLI: list / run / scaffold / validate / report
skills/                22 skill files (HS-SK-01 … HS-SK-22)
patterns.json          30-pattern database (CWE, severity, fix, signatures)
lab_app.py             vulnerable lab app (stdlib http.server, port 8765)
test_huntseeker.py     35-test unittest suite
gen_skills.py          regenerates the skill files
README.md              this file
LICENSE                MIT
.gitignore             never commit secrets, tokens, venv, __pycache__
```
