---
id: HS-SK-02
name: Web reconnaissance
class: recon
cwe: n/a
---

# Web reconnaissance

## Purpose
Passive and light active recon: map hosts, endpoints, tech stack and JS surface without aggressive scanning.

## When to use
First phase of any web engagement; re-run after the target changes.

## Steps
1. Enumerate subdomains from certificate transparency and DNS.
2. Probe live hosts and fingerprint the stack (headers, favicon, JS).
3. Collect JS files and search them for API endpoints and secrets.
4. Map forms, parameters and authenticated vs unauthenticated areas.
5. Rank the surface: authenticated APIs and file handling first.

## Validation
Recon findings are notes, not vulnerabilities — each needs its own hunt skill and validation.

## Fix guidance
N/A — recon is information gathering; findings it enables are fixed by their own class guidance.
