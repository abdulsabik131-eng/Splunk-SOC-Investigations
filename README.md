# Windows Security Log Investigation

A defensive Splunk investigation of Windows Security events from `windows_security_logs.csv`.

## Investigation sequence

- [x] 4625 — Failed logon
- [x] 4624 — Successful logon (summary reviewed; raw event correlation pending)
- [x] 4672 — Special privileges assigned (Logon ID correlation pending)
- [ ] 4688 — Process creation
- [ ] 4720 — User account created
- [ ] 4732 — Member added to a security-enabled local group
- [ ] 7045 — Service installed

## Report

See [`investigation-report.md`](investigation-report.md) for SPL, observations, validation notes, and the evidence checklist.

## Privacy

Sanitize usernames, IP addresses, hostnames, domain names, and any sensitive event data before publishing this repository publicly. Do not upload credentials, tokens, passwords, or unredacted production logs.
