---
id: HS-SK-08
name: Cross-site request forgery (CSRF)
class: csrf
cwe: CWE-352
---

# Cross-site request forgery (CSRF)

## Purpose
Detect missing CSRF protection on state-changing actions.

## When to use
Password/email change, money transfer, settings, delete actions, any POST without a token.

## Steps
1. Find a state-changing request and check for an anti-CSRF token.
2. Replay the request from another origin (cross-site form) in a lab.
3. Test token validation: remove it, reuse an old one, use another user's.
4. Check SameSite cookie attributes as defence-in-depth.

## Validation
State change succeeds from a cross-site request without a valid token.

## Fix guidance
Per-session anti-CSRF tokens on state-changing requests + SameSite=Lax/Strict cookies.
