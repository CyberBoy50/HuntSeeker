---
id: HS-SK-14
name: GraphQL abuse
class: graphql
cwe: CWE-770
---

# GraphQL abuse

## Purpose
Detect GraphQL issues: introspection exposure, deep queries, missing authz, batching abuse.

## When to use
Any /graphql endpoint, including ones found in JS bundles.

## Steps
1. Send an introspection query and see if the schema is returned.
2. Test depth: nested queries that multiply work.
3. Test object access (same IDOR checks, through GraphQL).
4. Test batching: many queries in one request.

## Validation
Schema disclosed, or an expensive/deep query accepted without limits, or data beyond the caller's rights returned.

## Fix guidance
Disable introspection in production, enforce query depth/complexity limits, authorize per-field.
