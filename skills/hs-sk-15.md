---
id: HS-SK-15
name: CORS misconfiguration
class: cors
cwe: CWE-942
---

# CORS misconfiguration

## Purpose
Detect CORS that lets an attacker origin read authenticated responses.

## When to use
APIs that send Access-Control-Allow-Origin with credentials.

## Steps
1. Send Origin: https://evil.example.com and read the response headers.
2. Check whether the origin is reflected and credentials are allowed.
3. Try null origin and subdomain tricks.
4. Confirm a browser would actually send credentials (fetch with credentials: include in a lab).

## Validation
Attacker origin reflected with Access-Control-Allow-Credentials: true on an authenticated endpoint.

## Fix guidance
Allow-list exact trusted origins; never reflect Origin with credentials enabled.
