---
id: HS-SK-20
name: Persistence checklist (authorized testing)
class: ad
cwe: CWE-829
---

# Persistence checklist (authorized testing)

## Purpose
A checklist for authorized persistence assessment: the places an attacker hides to survive reboots, and how to detect and remove each.

## When to use
Authorized internal assessments and incident-response readiness, on hosts you own or have permission to test.

## Steps
1. Windows: Run/RunOnce keys, scheduled tasks, services, WMI event subscriptions, COM hijacking, Startup folder.
2. Linux: cron, systemd services, .bashrc/profile, SSH authorized_keys, kernel modules.
3. For each location, record what is expected (baseline) vs what is unknown.
4. Detection: Sysmon events (1 process create, 11 file create, 13 registry), auditd rules, autoruns baseline diffs.
5. Report unknown entries with the fix: remove the entry, find the root cause.

## Validation
An unknown persistence entry confirmed against a known-good baseline, with the detection rule that would have caught it.

## Fix guidance
Baseline autoruns, alert on changes, restrict who can write to persistence locations, monitor with Sysmon/auditd.
