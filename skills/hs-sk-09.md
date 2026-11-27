---
id: HS-SK-09
name: Server-side template injection (SSTI)
class: ssti
cwe: CWE-94
---

# Server-side template injection (SSTI)

## Purpose
Detect template injection where user input is evaluated as template code.

## When to use
Any input rendered into a page by a template engine (names, messages, emails).

## Steps
1. Send a marker like {{7*7}} and look for 49 in the response.
2. Try engine syntaxes: {{ }}, ${ }, #{ }, <% %>.
3. Distinguish reflection (input echoed) from evaluation (7*7 became 49).
4. Stop at evaluation proof — do not achieve code execution.

## Validation
Arithmetic evaluated by the template engine (49 where {{7*7}} was sent).

## Fix guidance
Never render user input as template code — pass it as a variable; use logic-less templates.
