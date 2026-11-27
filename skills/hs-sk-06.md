---
id: HS-SK-06
name: Insecure direct object references (IDOR)
class: idor
cwe: CWE-639
---

# Insecure direct object references (IDOR)

## Purpose
Detect broken access control where changing an id in a request reaches another user's object.

## When to use
Any /user/123, /order/456, /document/789 style endpoint, and API ids.

## Steps
1. Create two accounts (or two objects) you own.
2. Request object A while authenticated as owner of B.
3. Try predictable ids, UUIDs from your own objects, and parameter tampering.
4. Check both read and write (GET vs POST/PUT/DELETE).
5. Record the exact request that crossed the boundary.

## Validation
Access to another user's object with only your own credentials, reproducible in a fresh session.

## Fix guidance
Enforce server-side authorization on every object access; never trust ids from the client.
