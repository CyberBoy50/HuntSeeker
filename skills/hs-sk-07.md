---
id: HS-SK-07
name: Open redirect
class: open-redirect
cwe: CWE-601
---

# Open redirect

## Purpose
Detect open redirects where a user-supplied URL is used as the redirect target.

## When to use
Login/logout redirects, ?next=, ?url=, ?return=, password-reset links.

## Steps
1. Supply https://evil.example.com/ as the redirect parameter.
2. Check for a 3xx response whose Location points at the attacker host.
3. Try bypasses: //evil.example.com, /%2fevil.example.com, javascript: (report only if it redirects).
4. Confirm the redirect actually happens in a browser-equivalent request.

## Validation
A 3xx Location header to the attacker-controlled host.

## Fix guidance
Allow-list redirect destinations or use relative paths only.
