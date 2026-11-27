---
id: HS-SK-21
name: Triage & the 7-Question Gate
class: validation
cwe: n/a
---

# Triage & the 7-Question Gate

## Purpose
Validate every candidate finding before it is reported. Nothing ships without passing all seven questions.

## When to use
After any hunt step produces a candidate finding, before writing the report.

## Steps
1. Q1 Reproducible — can you repeat it from a clean session?
2. Q2 Real impact — is the impact real and on the accepted-impact list?
3. Q3 In scope — is the asset authorized and in scope?
4. Q4 Root cause — do you know WHY it happens, not just that it does?
5. Q5 Minimal PoC — can you show it in the fewest steps?
6. Q6 Severity justified — is the severity honest, not inflated?
7. Q7 Evidence clean — is PII redacted and are no secrets included?

## Validation
All seven answers are yes. Any no means: investigate more, or drop it.

## Fix guidance
If a finding fails the gate, the fix is more investigation — not a louder report.
