---
id: HS-SK-05
name: Server-side request forgery (SSRF)
class: ssrf
cwe: CWE-918
---

# Server-side request forgery (SSRF)

## Purpose
Detect SSRF where the server fetches a URL you supply, reaching internal services or cloud metadata.

## When to use
URL parameters, webhooks, file-fetch features, PDF/image generators, avatar-by-URL.

## Steps
1. Point the parameter at a URL you control and confirm the server fetched it.
2. Test internal addresses (127.0.0.1, 169.254.169.254) only on your own lab.
3. Test redirect chains and URL-parser tricks (0x7f.0.0.1, decimal IPs).
4. Confirm what the server returns vs merely fetches.

## Validation
Server-side fetch of your controlled URL, or an internal response, proves SSRF. A fetch that returns nothing is still a finding if the request happened.

## Fix guidance
Allow-list schemes/hosts, validate and resolve the URL server-side, block private IP ranges, disable metadata access.
