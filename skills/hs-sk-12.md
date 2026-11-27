---
id: HS-SK-12
name: JWT weaknesses
class: jwt
cwe: CWE-347
---

# JWT weaknesses

## Purpose
Detect JWT flaws: none algorithm, weak secrets, missing verification, confused algorithms.

## When to use
Any API that accepts a JWT in Authorization or a cookie.

## Steps
1. Decode the token header/payload (base64) and read alg and claims.
2. Try alg=none, and try changing the payload without re-signing.
3. Try RS256->HS256 confusion only in your own lab with your own keys.
4. Check expiry, audience and issuer validation.

## Validation
A tampered or unsigned token is accepted by the server.

## Fix guidance
Verify signature with a strong key, enforce the expected algorithm, check exp/aud/iss, keep secrets secret.
