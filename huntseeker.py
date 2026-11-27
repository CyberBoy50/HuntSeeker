#!/usr/bin/env python3
"""
HuntSeeker v1.0.0 — standalone bug-hunting runner.

An original-code upgrade of the *idea* behind elementalsouls/Claude-BugHunter
(https://github.com/elementalsouls/Claude-BugHunter, MIT): that project is a
Claude Code skill bundle for external bug hunting. HuntSeeker is different:

  * It runs STANDALONE — pure Python 3.12 stdlib, no Claude Code, no paid API.
  * It adds an internal-AD / post-exploit skill bundle (detection & defense
    guidance, authorized-testing checklists) that the original lists as
    explicitly out of scope.
  * Its checks are deterministic rules that genuinely run against a target
    you own, and findings pass through a 7-Question validation gate before
    they are reported.
  * Optional free local-model mode: if Ollama is running on localhost it can
    add plain-language explanations. It is never required.

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
authorized security testing only. You are using it on your own
responsibility. The authors are not responsible for how you use it, or for
anything that happens because of your use. Only test systems, code, and data
you own or have explicit written permission to test — testing anything else
may be illegal (for example, PECA 2016 in Pakistan).

Usage:
    python3 huntseeker.py list [--class CLASS]
    python3 huntseeker.py run --url http://127.0.0.1:8765/ [--json] [--llm]
    python3 huntseeker.py scaffold --name NAME [--target URL]
    python3 huntseeker.py validate --file findings.json
    python3 huntseeker.py report --file findings.json [--out report.md]
"""

import argparse
import html
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"

DISCLAIMER = (
    "DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, or "
    "for anything that happens because of your use. Only test systems, code, "
    "and data you own or have explicit written permission to test — testing "
    "anything else may be illegal (for example, PECA 2016 in Pakistan)."
)

BANNER = f"""\
 _   _             _   ____            _
| | | |_   _ _ __ | |_/ ___|  ___  ___| | _____ _ __
| |_| | | | | '_ \\| __\\___ \\ / _ \\/ _ \\ |/ / _ \\ '__|
|  _  | |_| | | | | |_ ___) |  __/  __/   <  __/ |
|_| |_|\\__,_|_| |_|\\__|____/ \\___|\\___|_|\\_\\___|_|
HuntSeeker v{VERSION} — standalone bug-hunting runner (stdlib only)
{DISCLAIMER}
"""

# ---------------------------------------------------------------- paths

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SKILLS_DIR = os.path.join(BASE_DIR, "skills")
PATTERNS_FILE = os.path.join(BASE_DIR, "patterns.json")

# ---------------------------------------------------------------- skills


def parse_skill_file(path):
    """Parse one skills/*.md file. Frontmatter is a --- block of key: value."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    meta = {}
    body = text
    match = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.DOTALL)
    if match:
        for line in match.group(1).splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                meta[key.strip()] = value.strip()
        body = match.group(2)
    meta["_body"] = body.strip()
    meta["_file"] = os.path.basename(path)
    return meta


def load_skills(skills_dir=SKILLS_DIR):
    """Load every skill Markdown file. Returns a list sorted by id."""
    skills = []
    if not os.path.isdir(skills_dir):
        return skills
    for fname in sorted(os.listdir(skills_dir)):
        if fname.endswith(".md"):
            skills.append(parse_skill_file(os.path.join(skills_dir, fname)))
    skills.sort(key=lambda s: s.get("id", s.get("_file", "")))
    return skills


def list_skills(vuln_class=None):
    """Return the skill library, optionally filtered by class."""
    skills = load_skills()
    if vuln_class:
        skills = [s for s in skills if s.get("class", "").lower() == vuln_class.lower()]
    return skills


# ---------------------------------------------------------------- patterns


def load_patterns(path=PATTERNS_FILE):
    """Load patterns.json. Returns a list of pattern dicts."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data["patterns"]


def match_patterns(text, patterns=None):
    """Match deterministic signatures in *text* against the pattern DB.

    Each pattern carries a list of regex 'signatures'. A pattern matches
    when any signature matches. Returns the matching pattern dicts.
    """
    if patterns is None:
        patterns = load_patterns()
    hits = []
    for pattern in patterns:
        for sig in pattern.get("signatures", []):
            try:
                if re.search(sig, text, re.IGNORECASE):
                    hits.append(pattern)
                    break
            except re.error:
                continue
    return hits


# ---------------------------------------------------------------- http


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow redirects — we want to SEE the Location header."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, timeout=10):
    """GET *url* without following redirects.

    Returns (status, headers_dict_lowercase, body_text, final_url).
    Raises URLError on connection failure.
    """
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "HuntSeeker/1.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, _lower_headers(resp.headers), body, resp.geturl()
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, _lower_headers(exc.headers), body, exc.geturl()
    except urllib.error.URLError:
        raise


def _lower_headers(headers):
    out = {}
    for key, value in headers.items():
        out.setdefault(key.lower(), []).append(value)
    return out


def _single(headers, name):
    values = headers.get(name.lower(), [])
    return values[0] if values else None


# ---------------------------------------------------------------- checks


def check_security_headers(url, headers):
    """Missing security headers -> one finding per missing header."""
    expected = {
        "content-security-policy": (
            "Missing Content-Security-Policy",
            "CWE-693",
            "Medium",
            "Add a Content-Security-Policy header, e.g. "
            "default-src 'self'; script-src 'self'; object-src 'none'.",
        ),
        "x-frame-options": (
            "Missing X-Frame-Options (clickjacking)",
            "CWE-1021",
            "Low",
            "Send X-Frame-Options: DENY (or SAMEORIGIN) or use CSP "
            "frame-ancestors 'none'.",
        ),
        "x-content-type-options": (
            "Missing X-Content-Type-Options (MIME sniffing)",
            "CWE-693",
            "Low",
            "Send X-Content-Type-Options: nosniff.",
        ),
        "referrer-policy": (
            "Missing Referrer-Policy",
            "CWE-200",
            "Low",
            "Send Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
        ),
        "permissions-policy": (
            "Missing Permissions-Policy",
            "CWE-693",
            "Low",
            "Send Permissions-Policy restricting powerful features, e.g. "
            "camera=(), microphone=(), geolocation=().",
        ),
    }
    findings = []
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https":
        expected["strict-transport-security"] = (
            "Missing Strict-Transport-Security (HSTS)",
            "CWE-319",
            "Medium",
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        )
    for header, (title, cwe, severity, fix) in expected.items():
        if header not in headers:
            findings.append({
                "id": f"HS-HEADER-{header.upper()}",
                "title": title,
                "class": "security-misconfiguration",
                "cwe": cwe,
                "severity": severity,
                "url": url,
                "evidence": f"Response headers do not include {header}.",
                "fix": fix,
                "validated": False,
            })
    return findings


def check_cookie_flags(url, headers):
    """Session cookies missing Secure / HttpOnly / SameSite."""
    findings = []
    set_cookies = headers.get("set-cookie", [])
    for cookie in set_cookies:
        name = cookie.split(";", 1)[0].strip()
        lowered = cookie.lower()
        missing = []
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if urllib.parse.urlparse(url).scheme == "https" and "secure" not in lowered:
            missing.append("Secure")
        if missing:
            findings.append({
                "id": "HS-COOKIE-FLAGS",
                "title": f"Cookie missing flags: {', '.join(missing)}",
                "class": "security-misconfiguration",
                "cwe": "CWE-614",
                "severity": "Low",
                "url": url,
                "evidence": f"Set-Cookie: {cookie}",
                "fix": "Set cookies with HttpOnly, Secure (on HTTPS) and "
                       "SameSite=Lax (or Strict).",
                "validated": False,
            })
    return findings


def check_server_disclosure(url, headers):
    """Version-disclosing Server / X-Powered-By headers."""
    findings = []
    for header in ("server", "x-powered-by", "x-aspnet-version"):
        value = _single(headers, header)
        if value:
            findings.append({
                "id": f"HS-INFO-{header.upper()}",
                "title": f"Server version disclosed via {header} header",
                "class": "information-disclosure",
                "cwe": "CWE-200",
                "severity": "Low",
                "url": url,
                "evidence": f"{header}: {value}",
                "fix": "Remove or genericise version-disclosing headers "
                       "(e.g. Server: webserver) and keep software patched.",
                "validated": False,
            })
    return findings


def check_reflected_input(base_url, param="q"):
    """Probe whether input is reflected unescaped (reflected-XSS candidate).

    Sends a unique marker wrapped in an HTML tag. If the raw tag comes back
    in the response, the input is reflected without encoding.
    """
    marker = "HuntSeekerXSS7x9"
    payload = f"<b>{marker}</b>"
    probe = _with_param(base_url, param, payload)
    try:
        _status, _headers, body, _url = fetch(probe)
    except urllib.error.URLError as exc:
        return [], f"reflected-input probe failed: {exc.reason}"
    findings = []
    if payload in body:
        findings.append({
            "id": "HS-XSS-REFLECTED",
            "title": "Reflected input returned unescaped (reflected XSS candidate)",
            "class": "xss",
            "cwe": "CWE-79",
            "severity": "High",
            "url": probe,
            "evidence": f"Payload {payload!r} was reflected verbatim in the response body.",
            "fix": "Encode all user input for its output context (HTML-encode "
                   "in HTML, JS-encode in scripts) and set a strict "
                   "Content-Security-Policy. Validate the finding with the "
                   "7-Question Gate before reporting.",
            "validated": False,
        })
    elif marker in body:
        findings.append({
            "id": "HS-INPUT-REFLECTED",
            "title": "Input reflected but HTML-encoded",
            "class": "xss",
            "cwe": "CWE-79",
            "severity": "Informational",
            "url": probe,
            "evidence": f"Marker {marker!r} appears in the response, but the "
                        f"<b> tag was encoded — output encoding is working.",
            "fix": "No fix needed for this probe; keep output encoding on "
                   "every reflection point.",
            "validated": False,
        })
    return findings, None


def check_open_redirect(base_url, param="url"):
    """Probe open redirect: does the target 302 to an attacker host?"""
    evil = "https://evil.example.com/"
    probe = _with_param(base_url, param, evil)
    try:
        status, headers, _body, _url = fetch(probe)
    except urllib.error.URLError as exc:
        return [], f"open-redirect probe failed: {exc.reason}"
    findings = []
    location = _single(headers, "location")
    if status in (301, 302, 303, 307, 308) and location:
        host = urllib.parse.urlparse(location).netloc
        if host == "evil.example.com":
            findings.append({
                "id": "HS-OPEN-REDIRECT",
                "title": "Open redirect to attacker-controlled host",
                "class": "open-redirect",
                "cwe": "CWE-601",
                "severity": "Medium",
                "url": probe,
                "evidence": f"HTTP {status} with Location: {location}",
                "fix": "Only redirect to an allow-list of trusted hosts/paths, "
                       "or use relative redirects. Never pass a raw user "
                       "parameter to the Location header.",
                "validated": False,
            })
    return findings, None


def check_error_disclosure(url):
    """Probe a 404 page for stack-trace / error leakage."""
    probe = urllib.parse.urljoin(url, "/huntseeker-nonexistent-404-probe")
    try:
        _status, _headers, body, _url = fetch(probe)
    except urllib.error.URLError as exc:
        return [], f"error-disclosure probe failed: {exc.reason}"
    findings = []
    leak_signatures = [
        r"Traceback \(most recent call last\)",
        r"Stack trace:",
        r"SQL syntax.*MySQL|You have an error in your SQL syntax",
        r"ORA-\d{5}",
        r"Warning: .* on line \d+",
        r"Exception in thread",
    ]
    for sig in leak_signatures:
        match = re.search(sig, body, re.IGNORECASE)
        if match:
            findings.append({
                "id": "HS-ERROR-DISCLOSURE",
                "title": "Error page leaks stack trace / internals",
                "class": "information-disclosure",
                "cwe": "CWE-209",
                "severity": "Low",
                "url": probe,
                "evidence": f"404 response contains: {match.group(0)[:120]!r}",
                "fix": "Return a generic error page in production; log the "
                       "details server-side only.",
                "validated": False,
            })
            break
    return findings, None


def _with_param(url, param, value):
    parsed = urllib.parse.urlparse(url)
    query = dict(urllib.parse.parse_qsl(parsed.query))
    query[param] = value
    return urllib.parse.urlunparse(parsed._replace(
        query=urllib.parse.urlencode(query)))


def run_checks(url, checks=None):
    """Run the deterministic checks against *url*.

    Returns (findings, notes). *checks* is an optional list of check names
    to run; by default all checks run.
    """
    all_checks = ["headers", "cookies", "server", "reflected", "redirect", "error"]
    wanted = set(checks) if checks else set(all_checks)
    findings, notes = [], []

    try:
        status, headers, body, _final = fetch(url)
    except urllib.error.URLError as exc:
        return [], [f"Could not reach target {url}: {exc.reason}"]

    if "headers" in wanted:
        findings += check_security_headers(url, headers)
    if "cookies" in wanted:
        findings += check_cookie_flags(url, headers)
    if "server" in wanted:
        findings += check_server_disclosure(url, headers)
    if "reflected" in wanted:
        found, note = check_reflected_input(url)
        findings += found
        if note:
            notes.append(note)
    if "redirect" in wanted:
        found, note = check_open_redirect(url)
        findings += found
        if note:
            notes.append(note)
    if "error" in wanted:
        found, note = check_error_disclosure(url)
        findings += found
        if note:
            notes.append(note)

    # Cross-check the fetched body against the pattern database.
    for hit in match_patterns(body):
        if hit["id"] not in {f["id"] for f in findings}:
            findings.append({
                "id": hit["id"],
                "title": hit["name"],
                "class": hit["class"],
                "cwe": hit["cwe"],
                "severity": hit["severity"],
                "url": url,
                "evidence": "Pattern signature matched in the response body.",
                "fix": hit["fix"],
                "validated": False,
            })
    return findings, notes


# ---------------------------------------------------------------- ollama


def ollama_available(timeout=2):
    """True when a local Ollama server answers on 127.0.0.1:11434."""
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/api/tags")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def ollama_explain(finding, timeout=30):
    """Ask a local Ollama model to explain a finding in plain language.

    Returns the explanation string, or None when Ollama is unavailable.
    Never required — the deterministic engine is the default.
    """
    prompt = (
        "Explain this security finding in plain language for a CEH student, "
        "in 3 short sentences: what it is, why it matters, and the fix.\n"
        f"Finding: {finding['title']} ({finding['cwe']}, {finding['severity']}). "
        f"Evidence: {finding['evidence']} Fix: {finding['fix']}"
    )
    payload = json.dumps({
        "model": "llama3.2",
        "prompt": prompt,
        "stream": False,
    }).encode("utf-8")
    req = urllib.request.Request(
        "http://127.0.0.1:11434/api/generate",
        data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
        return data.get("response", "").strip() or None
    except Exception:
        return None


# ---------------------------------------------------------------- gate


GATE_QUESTIONS = [
    ("reproducible",
     "Q1 — Is the finding reproducible? (evidence / PoC steps recorded)"),
    ("real_impact",
     "Q2 — Is the impact real and on the accepted-impact list?"),
    ("in_scope",
     "Q3 — Is the asset in scope and authorized for testing?"),
    ("root_cause",
     "Q4 — Is the root cause identified (not just a symptom)?"),
    ("minimal_poc",
     "Q5 — Is there a minimal proof-of-concept?"),
    ("severity_justified",
     "Q6 — Is the severity justified (not inflated)?"),
    ("evidence_clean",
     "Q7 — Is the evidence clean (no PII / secrets leaked)?"),
]


def validate_finding(finding):
    """Run the 7-Question Gate over one finding dict.

    The finding's 'gate' dict holds yes/no answers per question key.
    Returns (passed: bool, answers: list of (key, question, passed)).
    """
    gate = finding.get("gate", {}) or {}
    answers = []
    for key, question in GATE_QUESTIONS:
        ok = gate.get(key) is True
        answers.append((key, question, ok))
    return all(ok for _k, _q, ok in answers), answers


def validate_findings(findings):
    """Validate a list of findings. Returns per-finding results."""
    results = []
    for finding in findings:
        passed, answers = validate_finding(finding)
        results.append({
            "id": finding.get("id", "?"),
            "title": finding.get("title", "?"),
            "passed": passed,
            "answers": [{"key": k, "question": q, "passed": ok}
                        for k, q, ok in answers],
        })
    return results


# ---------------------------------------------------------------- scaffold


def scaffold_engagement(name, target=None, base_dir="."):
    """Create an engagement folder with the standard structure."""
    root = os.path.join(base_dir, name)
    subdirs = ["recon", "findings", "evidence", "report"]
    for sub in subdirs:
        os.makedirs(os.path.join(root, sub), exist_ok=True)

    scope_text = f"""# Engagement: {name}

- Target: {target or "(fill in — only assets you own or have written permission to test)"}
- Started: {datetime.now(timezone.utc).date().isoformat()}
- Tester: Jahanzaib Yousaf (Cyber)

## Scope rules
- Only test systems you own or have explicit written permission to test.
- Stay inside the agreed scope. If a finding is out of scope, note it and stop.
- Every finding must pass the 7-Question Gate (`huntseeker validate`)
  before it is reported.

## Workflow
1. `recon/` — recon notes, subdomain/host lists, screenshots.
2. `findings/` — one JSON file per run (`huntseeker run --json` output).
3. `evidence/` — PoC screenshots, request/response captures (redact PII).
4. `report/` — final report (`huntseeker report` output).
"""
    with open(os.path.join(root, "scope.md"), "w", encoding="utf-8") as fh:
        fh.write(scope_text)
    with open(os.path.join(root, "findings", "findings-template.json"),
              "w", encoding="utf-8") as fh:
        json.dump([{
            "id": "HS-EXAMPLE",
            "title": "Example finding (replace me)",
            "class": "xss",
            "cwe": "CWE-79",
            "severity": "High",
            "url": target or "",
            "evidence": "",
            "fix": "",
            "validated": False,
            "gate": {key: False for key, _q in GATE_QUESTIONS},
        }], fh, indent=2)
    return root


# ---------------------------------------------------------------- report


def render_report(findings, target=None):
    """Render a Markdown report for a list of findings."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    by_sev = {}
    for f in findings:
        by_sev[f.get("severity", "?")] = by_sev.get(f.get("severity", "?"), 0) + 1
    lines = [
        "# HuntSeeker Report",
        "",
        f"Generated: {now}",
        f"Target: {target or '(not recorded)'}",
        f"Findings: {len(findings)}",
        "",
        "## Summary",
        "",
    ]
    for sev in ("Critical", "High", "Medium", "Low", "Informational"):
        if by_sev.get(sev):
            lines.append(f"- {sev}: {by_sev[sev]}")
    if not by_sev:
        lines.append("- No findings.")
    lines += ["", "## Findings", ""]
    for i, f in enumerate(findings, 1):
        lines += [
            f"### {i}. {f.get('title', '?')} [{f.get('severity', '?')}]",
            "",
            f"- ID: {f.get('id', '?')}",
            f"- Class: {f.get('class', '?')}",
            f"- CWE: {f.get('cwe', '?')}",
            f"- URL: {f.get('url', '?')}",
            f"- Validated (7-Question Gate): {'yes' if f.get('validated') else 'NO — validate before reporting'}",
            f"- Evidence: {f.get('evidence', '')}",
            f"- Fix: {f.get('fix', '')}",
            "",
        ]
    lines += ["", "---", "", DISCLAIMER, ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- cli


def build_parser():
    parser = argparse.ArgumentParser(
        prog="huntseeker",
        description="HuntSeeker — standalone bug-hunting runner. "
                    "Only test systems you own or have written permission to test.")
    sub = parser.add_subparsers(dest="command")

    p_list = sub.add_parser("list", help="List the skill library")
    p_list.add_argument("--class", dest="vuln_class", default=None,
                        help="Filter by class, e.g. xss, ad, sqli")

    p_run = sub.add_parser("run", help="Run deterministic checks against a target you own")
    p_run.add_argument("--url", required=True, help="Target URL (your own system only)")
    p_run.add_argument("--checks", default=None,
                       help="Comma-separated checks: headers,cookies,server,reflected,redirect,error")
    p_run.add_argument("--json", action="store_true", help="Print findings as JSON")
    p_run.add_argument("--out", default=None, help="Write findings JSON to this file")
    p_run.add_argument("--llm", action="store_true",
                       help="Also add plain-language explanations via local Ollama if present")

    p_scaffold = sub.add_parser("scaffold", help="Create an engagement folder")
    p_scaffold.add_argument("--name", required=True, help="Engagement folder name")
    p_scaffold.add_argument("--target", default=None, help="Target in scope")

    p_validate = sub.add_parser("validate", help="Run the 7-Question Gate over findings")
    p_validate.add_argument("--file", required=True, help="Findings JSON file")

    p_report = sub.add_parser("report", help="Render a Markdown report from findings")
    p_report.add_argument("--file", required=True, help="Findings JSON file")
    p_report.add_argument("--target", default=None, help="Target tested")
    p_report.add_argument("--out", default=None, help="Write report to this file (default: stdout)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not args.command:
        print(BANNER)
        print("Run `python3 huntseeker.py --help` for usage.")
        return 0

    if args.command == "list":
        skills = list_skills(args.vuln_class)
        print(BANNER)
        for skill in skills:
            print(f"{skill.get('id', '?'):>22}  [{skill.get('class', '?')}] "
                  f"{skill.get('name', '?')}  ({skill.get('cwe', 'n/a')})")
        print(f"\n{len(skills)} skill(s).")
        return 0

    if args.command == "run":
        print(BANNER)
        print(f"Target: {args.url}")
        print("Only test systems you own or have written permission to test.\n")
        checks = args.checks.split(",") if args.checks else None
        findings, notes = run_checks(args.url, checks)
        for note in notes:
            print(f"note: {note}")
        if args.llm:
            if ollama_available():
                print("Local Ollama detected — adding plain-language explanations.\n")
                for finding in findings:
                    explanation = ollama_explain(finding)
                    if explanation:
                        finding["llm_explanation"] = explanation
            else:
                print("note: --llm requested but no Ollama server on "
                      "127.0.0.1:11434 — deterministic rules engine used only.\n")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(findings, fh, indent=2)
            print(f"Wrote {len(findings)} finding(s) to {args.out}")
        if args.json:
            print(json.dumps(findings, indent=2))
        else:
            if not findings:
                print("No findings. (That does not prove the target is secure — "
                      "these are a small set of deterministic checks.)")
            for f in findings:
                print(f"[{f['severity']}] {f['id']} — {f['title']}")
                print(f"    {f['evidence']}")
                print(f"    Fix: {f['fix']}")
                if f.get("llm_explanation"):
                    print(f"    In plain words: {f['llm_explanation']}")
        print(f"\n{len(findings)} finding(s). Validate each with "
              "`huntseeker validate` before reporting.")
        return 0

    if args.command == "scaffold":
        root = scaffold_engagement(args.name, args.target)
        print(BANNER)
        print(f"Engagement folder created: {root}/")
        print("  scope.md  recon/  findings/  evidence/  report/")
        return 0

    if args.command == "validate":
        with open(args.file, encoding="utf-8") as fh:
            findings = json.load(fh)
        results = validate_findings(findings)
        print(BANNER)
        passed = 0
        for result in results:
            status = "PASS" if result["passed"] else "FAIL"
            print(f"[{status}] {result['id']} — {result['title']}")
            for answer in result["answers"]:
                mark = "yes" if answer["passed"] else "NO "
                print(f"    [{mark}] {answer['question']}")
            passed += 1 if result["passed"] else 0
        print(f"\n{passed}/{len(results)} finding(s) passed the 7-Question Gate.")
        if passed < len(results):
            print("Do NOT report findings that failed the gate.")
        return 0 if passed == len(results) else 1

    if args.command == "report":
        with open(args.file, encoding="utf-8") as fh:
            findings = json.load(fh)
        text = render_report(findings, args.target)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"Report written to {args.out}")
        else:
            print(text)
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
