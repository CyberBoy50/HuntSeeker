---
id: HS-SK-18
name: DCSync detection
class: ad
cwe: CWE-862
---

# DCSync detection

## Purpose
Recognize and detect DCSync: replication-based credential theft that needs Domain Controller replication rights. Detection/defense guidance and authorized-assessment checklists only.

## When to use
Authorized AD assessments and blue-team detection work, on a domain you own or have permission to assess.

## Steps
1. Audit who holds replication rights (DS-Replication-Get-Changes / Get-Changes-All) — by default only Domain Controllers.
2. Detection: watch for event 4662 with the replication GUIDs, and 4720/4742 anomalies.
3. Detection: alert on replication requests from non-DC hosts or accounts.
4. Assessment checklist: list every principal with replication rights, remove any that is not a DC.
5. Fix: strip replication rights from non-DCs, protect DCs, monitor 4662.

## Validation
Detection confirmed by a 4662 event for replication rights from a non-DC principal in your own logs, or an audit finding listing the over-privileged account.

## Fix guidance
Grant replication rights only to Domain Controllers; audit 4662; alert on replication from non-DC hosts.
