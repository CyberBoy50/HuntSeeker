---
id: HS-SK-17
name: Kerberoasting detection
class: ad
cwe: CWE-863
---

# Kerberoasting detection

## Purpose
Recognize and detect Kerberoasting: service accounts with weak passwords whose tickets can be cracked offline. This skill is detection/defense guidance and authorized-assessment checklists — it does not perform the attack.

## When to use
Authorized AD assessments and blue-team detection work, on a domain you own or have permission to assess.

## Steps
1. Inventory service accounts (SPNs) and check for weak, old or never-rotated passwords.
2. Detection: watch for event 4769 with RC4 encryption (0x17) and ticket requests for service accounts from unusual hosts.
3. Detection: alert on a single account requesting many service tickets in a short window.
4. Assessment checklist: SPN inventory, password age, AES-only enforcement, managed service accounts.
5. Fix: rotate to long random passwords, use Group Managed Service Accounts, enforce AES Kerberos.

## Validation
Detection confirmed by a matching 4769 event pattern in your own logs, or an assessment finding backed by the SPN inventory.

## Fix guidance
Use gMSAs, long random service-account passwords, enforce AES, monitor 4769 RC4 ticket requests.
