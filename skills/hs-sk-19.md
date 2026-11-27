---
id: HS-SK-19
name: Privilege-escalation checklist (authorized testing)
class: ad
cwe: CWE-269
---

# Privilege-escalation checklist (authorized testing)

## Purpose
A checklist for authorized privilege-escalation assessment: misconfigurations that let a low-privilege user gain admin, and how to detect and fix each.

## When to use
Authorized internal assessments (Windows and Linux hosts you own or have permission to test).

## Steps
1. Windows: unquoted service paths, weak service permissions, AlwaysInstallElevated, writable Program Files.
2. Windows: SeImpersonatePrivilege / SeAssignPrimaryTokenPrivilege holders, stored credentials, scheduled tasks.
3. Linux: SUID binaries, sudo rules (NOPASSWD), writable cron, Docker socket access.
4. For each item found, record the exact misconfiguration and the detection (event IDs / audit rules).
5. Report with the fix, never with a live exploit payload.

## Validation
Each item is confirmed by the configuration itself (e.g. the service path, the sudoers line), not by executing the escalation.

## Fix guidance
Fix the misconfiguration: quote service paths, least-privilege service accounts, remove NOPASSWD sudo, audit SUID binaries.
