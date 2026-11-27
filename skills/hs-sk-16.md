---
id: HS-SK-16
name: AD mapping (BloodHound-style) — detection & defense
class: ad
cwe: CWE-862
---

# AD mapping (BloodHound-style) — detection & defense

## Purpose
Understand Active Directory attack paths so you can DETECT them: map users, groups, sessions and trust relationships from authorized audit data, and find the paths an attacker would use.

## When to use
Authorized internal assessments, AD hardening reviews, detection-rule design. Only on a domain you own or have written permission to assess.

## Steps
1. Collect authorized audit data: group memberships, GPOs, session data, ACLs (read-only collection).
2. Build the graph: users -> groups -> computers, marking privileged accounts (Domain Admins, etc.).
3. Find shortest paths from a low-privilege user to Domain Admin.
4. For each path, write the DETECTION: which Windows event IDs fire (4624/4625 logons, 4672 special privileges, 4768/4769 Kerberos).
5. Recommend the fix: remove the excessive right, tier the admin model, enable LAPS.

## Validation
A path is confirmed only from real collected data in the authorized environment, with the detection rule and the fix written next to it.

## Fix guidance
Remove standing privilege, tier admins, monitor the event IDs on each path, alert on unexpected privileged logons.
