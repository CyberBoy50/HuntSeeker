---
id: HS-SK-13
name: OAuth & SSO flaws
class: oauth
cwe: CWE-384
---

# OAuth & SSO flaws

## Purpose
Detect OAuth flaws: open redirect_uri, missing state, code leakage, token misuse.

## When to use
Login with Google/GitHub/etc., redirect_uri and state parameters, callback endpoints.

## Steps
1. Change redirect_uri to your own domain and see if it is accepted.
2. Remove the state parameter and check whether the flow still completes.
3. Check whether the code is leaked in a referrer or a redirect.
4. Verify the token is bound to the right client and audience.

## Validation
An authorization code or token delivered to an attacker-controlled redirect_uri, or a flow that completes without state.

## Fix guidance
Exact-match redirect_uri allow-list, mandatory state + PKCE, short-lived codes, never leak codes in URLs.
