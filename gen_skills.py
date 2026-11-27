#!/usr/bin/env python3
"""Generate HuntSeeker skill files (original content, written for this tool)."""
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "skills")
os.makedirs(OUT, exist_ok=True)

# (id, name, class, cwe, purpose, when, steps, validation, fix)
SKILLS = [
    ("HS-SK-01", "Bug-hunting methodology", "methodology", "n/a",
     "The 5-phase non-linear workflow: recon, map & rank, hunt, validate, report — with scope enforced at every step.",
     "At the start of every engagement, before any probe is sent.",
     "1. Confirm written authorization and the exact in-scope assets.\n"
     "2. Recon passively first (DNS, certificates, public pages).\n"
     "3. Map the attack surface and rank it by exposure and data value.\n"
     "4. Hunt one class at a time with the matching skill.\n"
     "5. Validate every candidate finding through the 7-Question Gate.\n"
     "6. Report with a minimal PoC, root cause, impact and fix.",
     "A finding is only reported after it passes all 7 gate questions; anything unvalidated stays in notes.",
     "Process fix: no scope, no test — authorization is the first control, not an afterthought."),

    ("HS-SK-02", "Web reconnaissance", "recon", "n/a",
     "Passive and light active recon: map hosts, endpoints, tech stack and JS surface without aggressive scanning.",
     "First phase of any web engagement; re-run after the target changes.",
     "1. Enumerate subdomains from certificate transparency and DNS.\n"
     "2. Probe live hosts and fingerprint the stack (headers, favicon, JS).\n"
     "3. Collect JS files and search them for API endpoints and secrets.\n"
     "4. Map forms, parameters and authenticated vs unauthenticated areas.\n"
     "5. Rank the surface: authenticated APIs and file handling first.",
     "Recon findings are notes, not vulnerabilities — each needs its own hunt skill and validation.",
     "N/A — recon is information gathering; findings it enables are fixed by their own class guidance."),

    ("HS-SK-03", "Reflected & stored XSS", "xss", "CWE-79",
     "Detect cross-site scripting where attacker input is reflected in a page or stored and shown to other users.",
     "Any page that echoes user input: search boxes, error pages, profile fields, comments.",
     "1. Send a unique marker and check whether it is reflected.\n"
     "2. Send a harmless tag (<b>marker</b>) and check if it returns unescaped.\n"
     "3. Test each reflection context: HTML body, attribute, script, URL.\n"
     "4. For stored XSS, submit input, then view it as another user/session.\n"
     "5. Confirm impact: can script run in a victim's browser (alert is enough in a lab)?",
     "Reproduction must show the unescaped payload in the response and, for stored XSS, persistence across sessions. Encoded output = not vulnerable.",
     "Encode output for its context, validate input, and add a strict Content-Security-Policy."),

    ("HS-SK-04", "SQL injection", "sqli", "CWE-89",
     "Detect SQL injection by observing error, boolean and time-based behaviour — never by dumping data.",
     "Parameters that reach a database: ids, search terms, sort/order fields, filters.",
     "1. Send a single quote and a benign value; compare responses.\n"
     "2. Test boolean conditions (1=1 vs 1=2) for a different response.\n"
     "3. Test time-based behaviour only where authorized and rate-limited.\n"
     "4. Identify the injection point and the query type; stop at proof of injection.\n"
     "5. Never extract tables, rows or credentials — proof of injection is the finding.",
     "Boolean or error-based difference that disappears when the payload is removed. Report the injection point, not extracted data.",
     "Use parameterized queries / prepared statements everywhere; never build SQL by string concatenation."),

    ("HS-SK-05", "Server-side request forgery (SSRF)", "ssrf", "CWE-918",
     "Detect SSRF where the server fetches a URL you supply, reaching internal services or cloud metadata.",
     "URL parameters, webhooks, file-fetch features, PDF/image generators, avatar-by-URL.",
     "1. Point the parameter at a URL you control and confirm the server fetched it.\n"
     "2. Test internal addresses (127.0.0.1, 169.254.169.254) only on your own lab.\n"
     "3. Test redirect chains and URL-parser tricks (0x7f.0.0.1, decimal IPs).\n"
     "4. Confirm what the server returns vs merely fetches.",
     "Server-side fetch of your controlled URL, or an internal response, proves SSRF. A fetch that returns nothing is still a finding if the request happened.",
     "Allow-list schemes/hosts, validate and resolve the URL server-side, block private IP ranges, disable metadata access."),

    ("HS-SK-06", "Insecure direct object references (IDOR)", "idor", "CWE-639",
     "Detect broken access control where changing an id in a request reaches another user's object.",
     "Any /user/123, /order/456, /document/789 style endpoint, and API ids.",
     "1. Create two accounts (or two objects) you own.\n"
     "2. Request object A while authenticated as owner of B.\n"
     "3. Try predictable ids, UUIDs from your own objects, and parameter tampering.\n"
     "4. Check both read and write (GET vs POST/PUT/DELETE).\n"
     "5. Record the exact request that crossed the boundary.",
     "Access to another user's object with only your own credentials, reproducible in a fresh session.",
     "Enforce server-side authorization on every object access; never trust ids from the client."),

    ("HS-SK-07", "Open redirect", "open-redirect", "CWE-601",
     "Detect open redirects where a user-supplied URL is used as the redirect target.",
     "Login/logout redirects, ?next=, ?url=, ?return=, password-reset links.",
     "1. Supply https://evil.example.com/ as the redirect parameter.\n"
     "2. Check for a 3xx response whose Location points at the attacker host.\n"
     "3. Try bypasses: //evil.example.com, /%2fevil.example.com, javascript: (report only if it redirects).\n"
     "4. Confirm the redirect actually happens in a browser-equivalent request.",
     "A 3xx Location header to the attacker-controlled host.",
     "Allow-list redirect destinations or use relative paths only."),

    ("HS-SK-08", "Cross-site request forgery (CSRF)", "csrf", "CWE-352",
     "Detect missing CSRF protection on state-changing actions.",
     "Password/email change, money transfer, settings, delete actions, any POST without a token.",
     "1. Find a state-changing request and check for an anti-CSRF token.\n"
     "2. Replay the request from another origin (cross-site form) in a lab.\n"
     "3. Test token validation: remove it, reuse an old one, use another user's.\n"
     "4. Check SameSite cookie attributes as defence-in-depth.",
     "State change succeeds from a cross-site request without a valid token.",
     "Per-session anti-CSRF tokens on state-changing requests + SameSite=Lax/Strict cookies."),

    ("HS-SK-09", "Server-side template injection (SSTI)", "ssti", "CWE-94",
     "Detect template injection where user input is evaluated as template code.",
     "Any input rendered into a page by a template engine (names, messages, emails).",
     "1. Send a marker like {{7*7}} and look for 49 in the response.\n"
     "2. Try engine syntaxes: {{ }}, ${ }, #{ }, <% %>.\n"
     "3. Distinguish reflection (input echoed) from evaluation (7*7 became 49).\n"
     "4. Stop at evaluation proof — do not achieve code execution.",
     "Arithmetic evaluated by the template engine (49 where {{7*7}} was sent).",
     "Never render user input as template code — pass it as a variable; use logic-less templates."),

    ("HS-SK-10", "Local file inclusion / path traversal", "lfi", "CWE-22",
     "Detect path traversal where a file parameter reaches the filesystem.",
     "File download/view parameters, ?page=, ?file=, language/theme selectors.",
     "1. Try ../ traversal with a marker file you created in the lab.\n"
     "2. Try absolute paths and null-byte / encoding tricks.\n"
     "3. Confirm the file content returned is the file you asked for.\n"
     "4. Never read real system files outside your own lab.",
     "Contents of a file outside the intended directory returned in the response.",
     "Allow-list file names, resolve paths inside a base directory, reject separators."),

    ("HS-SK-11", "Unrestricted file upload", "file-upload", "CWE-434",
     "Detect file-upload flaws: dangerous types accepted, executed, or served unsafely.",
     "Avatar, document, attachment and import upload features.",
     "1. Upload a harmless text file and note where it is stored and served.\n"
     "2. Try double extensions (file.php.jpg), case tricks, and content-type spoofing.\n"
     "3. Check whether uploaded files are executed or served with a dangerous content type.\n"
     "4. Never upload a real shell — a marker file that proves execution path is enough.",
     "An uploaded file with a dangerous extension is stored and reachable, or its content type allows script execution.",
     "Allow-list extensions and content types, rename files, store outside the web root, serve with safe headers."),

    ("HS-SK-12", "JWT weaknesses", "jwt", "CWE-347",
     "Detect JWT flaws: none algorithm, weak secrets, missing verification, confused algorithms.",
     "Any API that accepts a JWT in Authorization or a cookie.",
     "1. Decode the token header/payload (base64) and read alg and claims.\n"
     "2. Try alg=none, and try changing the payload without re-signing.\n"
     "3. Try RS256->HS256 confusion only in your own lab with your own keys.\n"
     "4. Check expiry, audience and issuer validation.",
     "A tampered or unsigned token is accepted by the server.",
     "Verify signature with a strong key, enforce the expected algorithm, check exp/aud/iss, keep secrets secret."),

    ("HS-SK-13", "OAuth & SSO flaws", "oauth", "CWE-384",
     "Detect OAuth flaws: open redirect_uri, missing state, code leakage, token misuse.",
     "Login with Google/GitHub/etc., redirect_uri and state parameters, callback endpoints.",
     "1. Change redirect_uri to your own domain and see if it is accepted.\n"
     "2. Remove the state parameter and check whether the flow still completes.\n"
     "3. Check whether the code is leaked in a referrer or a redirect.\n"
     "4. Verify the token is bound to the right client and audience.",
     "An authorization code or token delivered to an attacker-controlled redirect_uri, or a flow that completes without state.",
     "Exact-match redirect_uri allow-list, mandatory state + PKCE, short-lived codes, never leak codes in URLs."),

    ("HS-SK-14", "GraphQL abuse", "graphql", "CWE-770",
     "Detect GraphQL issues: introspection exposure, deep queries, missing authz, batching abuse.",
     "Any /graphql endpoint, including ones found in JS bundles.",
     "1. Send an introspection query and see if the schema is returned.\n"
     "2. Test depth: nested queries that multiply work.\n"
     "3. Test object access (same IDOR checks, through GraphQL).\n"
     "4. Test batching: many queries in one request.",
     "Schema disclosed, or an expensive/deep query accepted without limits, or data beyond the caller's rights returned.",
     "Disable introspection in production, enforce query depth/complexity limits, authorize per-field."),

    ("HS-SK-15", "CORS misconfiguration", "cors", "CWE-942",
     "Detect CORS that lets an attacker origin read authenticated responses.",
     "APIs that send Access-Control-Allow-Origin with credentials.",
     "1. Send Origin: https://evil.example.com and read the response headers.\n"
     "2. Check whether the origin is reflected and credentials are allowed.\n"
     "3. Try null origin and subdomain tricks.\n"
     "4. Confirm a browser would actually send credentials (fetch with credentials: include in a lab).",
     "Attacker origin reflected with Access-Control-Allow-Credentials: true on an authenticated endpoint.",
     "Allow-list exact trusted origins; never reflect Origin with credentials enabled."),

    ("HS-SK-16", "AD mapping (BloodHound-style) — detection & defense", "ad", "CWE-862",
     "Understand Active Directory attack paths so you can DETECT them: map users, groups, sessions and trust relationships from authorized audit data, and find the paths an attacker would use.",
     "Authorized internal assessments, AD hardening reviews, detection-rule design. Only on a domain you own or have written permission to assess.",
     "1. Collect authorized audit data: group memberships, GPOs, session data, ACLs (read-only collection).\n"
     "2. Build the graph: users -> groups -> computers, marking privileged accounts (Domain Admins, etc.).\n"
     "3. Find shortest paths from a low-privilege user to Domain Admin.\n"
     "4. For each path, write the DETECTION: which Windows event IDs fire (4624/4625 logons, 4672 special privileges, 4768/4769 Kerberos).\n"
     "5. Recommend the fix: remove the excessive right, tier the admin model, enable LAPS.",
     "A path is confirmed only from real collected data in the authorized environment, with the detection rule and the fix written next to it.",
     "Remove standing privilege, tier admins, monitor the event IDs on each path, alert on unexpected privileged logons."),

    ("HS-SK-17", "Kerberoasting detection", "ad", "CWE-863",
     "Recognize and detect Kerberoasting: service accounts with weak passwords whose tickets can be cracked offline. This skill is detection/defense guidance and authorized-assessment checklists — it does not perform the attack.",
     "Authorized AD assessments and blue-team detection work, on a domain you own or have permission to assess.",
     "1. Inventory service accounts (SPNs) and check for weak, old or never-rotated passwords.\n"
     "2. Detection: watch for event 4769 with RC4 encryption (0x17) and ticket requests for service accounts from unusual hosts.\n"
     "3. Detection: alert on a single account requesting many service tickets in a short window.\n"
     "4. Assessment checklist: SPN inventory, password age, AES-only enforcement, managed service accounts.\n"
     "5. Fix: rotate to long random passwords, use Group Managed Service Accounts, enforce AES Kerberos.",
     "Detection confirmed by a matching 4769 event pattern in your own logs, or an assessment finding backed by the SPN inventory.",
     "Use gMSAs, long random service-account passwords, enforce AES, monitor 4769 RC4 ticket requests."),

    ("HS-SK-18", "DCSync detection", "ad", "CWE-862",
     "Recognize and detect DCSync: replication-based credential theft that needs Domain Controller replication rights. Detection/defense guidance and authorized-assessment checklists only.",
     "Authorized AD assessments and blue-team detection work, on a domain you own or have permission to assess.",
     "1. Audit who holds replication rights (DS-Replication-Get-Changes / Get-Changes-All) — by default only Domain Controllers.\n"
     "2. Detection: watch for event 4662 with the replication GUIDs, and 4720/4742 anomalies.\n"
     "3. Detection: alert on replication requests from non-DC hosts or accounts.\n"
     "4. Assessment checklist: list every principal with replication rights, remove any that is not a DC.\n"
     "5. Fix: strip replication rights from non-DCs, protect DCs, monitor 4662.",
     "Detection confirmed by a 4662 event for replication rights from a non-DC principal in your own logs, or an audit finding listing the over-privileged account.",
     "Grant replication rights only to Domain Controllers; audit 4662; alert on replication from non-DC hosts."),

    ("HS-SK-19", "Privilege-escalation checklist (authorized testing)", "ad", "CWE-269",
     "A checklist for authorized privilege-escalation assessment: misconfigurations that let a low-privilege user gain admin, and how to detect and fix each.",
     "Authorized internal assessments (Windows and Linux hosts you own or have permission to test).",
     "1. Windows: unquoted service paths, weak service permissions, AlwaysInstallElevated, writable Program Files.\n"
     "2. Windows: SeImpersonatePrivilege / SeAssignPrimaryTokenPrivilege holders, stored credentials, scheduled tasks.\n"
     "3. Linux: SUID binaries, sudo rules (NOPASSWD), writable cron, Docker socket access.\n"
     "4. For each item found, record the exact misconfiguration and the detection (event IDs / audit rules).\n"
     "5. Report with the fix, never with a live exploit payload.",
     "Each item is confirmed by the configuration itself (e.g. the service path, the sudoers line), not by executing the escalation.",
     "Fix the misconfiguration: quote service paths, least-privilege service accounts, remove NOPASSWD sudo, audit SUID binaries."),

    ("HS-SK-20", "Persistence checklist (authorized testing)", "ad", "CWE-829",
     "A checklist for authorized persistence assessment: the places an attacker hides to survive reboots, and how to detect and remove each.",
     "Authorized internal assessments and incident-response readiness, on hosts you own or have permission to test.",
     "1. Windows: Run/RunOnce keys, scheduled tasks, services, WMI event subscriptions, COM hijacking, Startup folder.\n"
     "2. Linux: cron, systemd services, .bashrc/profile, SSH authorized_keys, kernel modules.\n"
     "3. For each location, record what is expected (baseline) vs what is unknown.\n"
     "4. Detection: Sysmon events (1 process create, 11 file create, 13 registry), auditd rules, autoruns baseline diffs.\n"
     "5. Report unknown entries with the fix: remove the entry, find the root cause.",
     "An unknown persistence entry confirmed against a known-good baseline, with the detection rule that would have caught it.",
     "Baseline autoruns, alert on changes, restrict who can write to persistence locations, monitor with Sysmon/auditd."),

    ("HS-SK-21", "Triage & the 7-Question Gate", "validation", "n/a",
     "Validate every candidate finding before it is reported. Nothing ships without passing all seven questions.",
     "After any hunt step produces a candidate finding, before writing the report.",
     "1. Q1 Reproducible — can you repeat it from a clean session?\n"
     "2. Q2 Real impact — is the impact real and on the accepted-impact list?\n"
     "3. Q3 In scope — is the asset authorized and in scope?\n"
     "4. Q4 Root cause — do you know WHY it happens, not just that it does?\n"
     "5. Q5 Minimal PoC — can you show it in the fewest steps?\n"
     "6. Q6 Severity justified — is the severity honest, not inflated?\n"
     "7. Q7 Evidence clean — is PII redacted and are no secrets included?",
     "All seven answers are yes. Any no means: investigate more, or drop it.",
     "If a finding fails the gate, the fix is more investigation — not a louder report."),

    ("HS-SK-22", "Report writing", "reporting", "n/a",
     "Write a report the defender can act on: title, severity, impact, root cause, minimal PoC, fix.",
     "At the end of an engagement, after the gate has passed.",
     "1. One finding per section; title states the flaw, not the tool.\n"
     "2. Severity with justification, mapped to CWE.\n"
     "3. Impact in the target's own terms (what data, whose accounts).\n"
     "4. Minimal PoC: exact steps, no extra noise.\n"
     "5. Fix: the concrete change, with a code or config example.\n"
     "6. Redact PII and secrets; keep evidence minimal.",
     "A defender who has never seen the target can reproduce the finding and apply the fix from the report alone.",
     "A report nobody can act on is a bug in the report — rewrite it."),
]

for sid, name, cls, cwe, purpose, when, steps, validation, fix in SKILLS:
    content = f"""---
id: {sid}
name: {name}
class: {cls}
cwe: {cwe}
---

# {name}

## Purpose
{purpose}

## When to use
{when}

## Steps
{steps}

## Validation
{validation}

## Fix guidance
{fix}
"""
    with open(os.path.join(OUT, f"{sid.lower()}.md"), "w", encoding="utf-8") as fh:
        fh.write(content)

print(f"Wrote {len(SKILLS)} skill files to {OUT}")
