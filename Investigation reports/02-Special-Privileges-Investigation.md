# Special Privileges Investigation – Event ID 4672

## 1. Objective

The objective of this investigation is to identify whether a user logon session received special privileges on a Windows system.

## 2. Event ID 4672 – Special Privileges Assigned

**Description:** Event ID 4672 is generated when special privileges are assigned to a new logon session.

### Investigation Findings

The investigation focused on the `rthompson` account, which was associated with suspicious authentication activity in the previous investigation.

The following privileges were observed in the investigation notes:

| Privilege | Description |
|---|---|
| SeDebugPrivilege | Allows debugging and access to processes |
| SeTcbPrivilege | Allows acting as part of the operating system |
| SeBackupPrivilege | Allows bypassing certain file access restrictions for backup operations |

### Key Observations

- The `rthompson` account was associated with an Event ID 4672 record.
- Three sensitive privileges were listed in the investigation notes.
- These privileges require verification against the account's expected permissions.
- Event ID 4672 indicates privilege assignment, but does not independently prove malicious privilege use.

## 3. Correlation with Previous Events

The previous investigation identified:

- Event ID 4625 – Repeated failed login attempts.
- Event ID 4624 – A reported successful login.
- Event ID 4672 – Special privileges assigned to a logon session.

These events should be correlated using the same host, account, timestamp and Logon ID.

## 4. Conclusion

The investigation identified special privileges associated with the `rthompson` account.

The presence of SeDebugPrivilege, SeTcbPrivilege and SeBackupPrivilege makes this account a high-priority investigation target.

Further analysis of process creation events (4688) is required to determine whether any unusual process activity occurred during the relevant session.

## Evidence

![Event ID 4672 – Special Privileges Assigned](../screenshots/04-Event%20ID%20-%204672.png)

