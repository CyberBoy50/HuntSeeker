---
id: HS-SK-03
name: Reflected & stored XSS
class: xss
cwe: CWE-79
---

# Reflected & stored XSS

## Purpose
Detect cross-site scripting where attacker input is reflected in a page or stored and shown to other users.

## When to use
Any page that echoes user input: search boxes, error pages, profile fields, comments.

## Steps
1. Send a unique marker and check whether it is reflected.
2. Send a harmless tag (<b>marker</b>) and check if it returns unescaped.
3. Test each reflection context: HTML body, attribute, script, URL.
4. For stored XSS, submit input, then view it as another user/session.
5. Confirm impact: can script run in a victim's browser (alert is enough in a lab)?

## Validation
Reproduction must show the unescaped payload in the response and, for stored XSS, persistence across sessions. Encoded output = not vulnerable.

## Fix guidance
Encode output for its context, validate input, and add a strict Content-Security-Policy.
