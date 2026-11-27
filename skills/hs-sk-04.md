---
id: HS-SK-04
name: SQL injection
class: sqli
cwe: CWE-89
---

# SQL injection

## Purpose
Detect SQL injection by observing error, boolean and time-based behaviour — never by dumping data.

## When to use
Parameters that reach a database: ids, search terms, sort/order fields, filters.

## Steps
1. Send a single quote and a benign value; compare responses.
2. Test boolean conditions (1=1 vs 1=2) for a different response.
3. Test time-based behaviour only where authorized and rate-limited.
4. Identify the injection point and the query type; stop at proof of injection.
5. Never extract tables, rows or credentials — proof of injection is the finding.

## Validation
Boolean or error-based difference that disappears when the payload is removed. Report the injection point, not extracted data.

## Fix guidance
Use parameterized queries / prepared statements everywhere; never build SQL by string concatenation.
