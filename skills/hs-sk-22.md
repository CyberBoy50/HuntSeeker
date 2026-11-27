---
id: HS-SK-22
name: Report writing
class: reporting
cwe: n/a
---

# Report writing

## Purpose
Write a report the defender can act on: title, severity, impact, root cause, minimal PoC, fix.

## When to use
At the end of an engagement, after the gate has passed.

## Steps
1. One finding per section; title states the flaw, not the tool.
2. Severity with justification, mapped to CWE.
3. Impact in the target's own terms (what data, whose accounts).
4. Minimal PoC: exact steps, no extra noise.
5. Fix: the concrete change, with a code or config example.
6. Redact PII and secrets; keep evidence minimal.

## Validation
A defender who has never seen the target can reproduce the finding and apply the fix from the report alone.

## Fix guidance
A report nobody can act on is a bug in the report — rewrite it.
