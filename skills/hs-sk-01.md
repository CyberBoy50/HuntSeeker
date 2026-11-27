---
id: HS-SK-01
name: Bug-hunting methodology
class: methodology
cwe: n/a
---

# Bug-hunting methodology

## Purpose
The 5-phase non-linear workflow: recon, map & rank, hunt, validate, report — with scope enforced at every step.

## When to use
At the start of every engagement, before any probe is sent.

## Steps
1. Confirm written authorization and the exact in-scope assets.
2. Recon passively first (DNS, certificates, public pages).
3. Map the attack surface and rank it by exposure and data value.
4. Hunt one class at a time with the matching skill.
5. Validate every candidate finding through the 7-Question Gate.
6. Report with a minimal PoC, root cause, impact and fix.

## Validation
A finding is only reported after it passes all 7 gate questions; anything unvalidated stays in notes.

## Fix guidance
Process fix: no scope, no test — authorization is the first control, not an afterthought.
