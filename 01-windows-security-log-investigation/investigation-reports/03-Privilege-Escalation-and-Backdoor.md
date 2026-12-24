# 03 - Privilege Escalation & Backdoor Account Creation

## 1. Objective
The objective of this investigation is to identify privilege escalation activities and the creation of unauthorized backdoor accounts on `WIN-FIN-001` by correlating Windows Security Event IDs `4672`, `4688`, `4720`, and `4732` in Splunk.

---

## 2. Event ID 4672 - Special Privileges Assigned to New Logon
**Description:** Event ID `4672` logs when administrative or sensitive user rights are assigned to a logon session.

### SPL Query
```spl
source="windows_security_logs.csv" event_id=4672 user=rthompson 
| table _time, workstation, user, privileges
```

### Investigation Findings
* **Timestamp:** `2024-03-15 03:12:00.467 AM`
* **User & Host:** `rthompson` on `WIN-FIN-001`
* **Assigned Privileges:** `SeDebugPrivilege`, `SeTcbPrivilege`, `SeBackupPrivilege`
* **Impact:** `SeDebugPrivilege` allows full access to inspect and modify system-level processes, confirming high-privilege administrative access under the compromised account.

---

## 3. Event ID 4688 - Process Creation (`net.exe` Execution)
**Description:** Event ID `4688` captures command-line executions used to create local user accounts and modify group memberships.

### SPL Query
```spl
source="windows_security_logs.csv" event_id=4688 user=rthompson process_name="net.exe" 
| table _time, workstation, user, parent_process, process_name, command_line
```

### Investigation Findings
* **Command 1 (`2024-03-15 03:12:00.468 AM`):**
  * **Process Chain:** `cmd.exe` -> `net.exe`
  * **Command Line:** `net user hacker P@ssw0rd /add`
  * **Action:** Created a new local backdoor user account named `hacker`.
* **Command 2 (`2024-03-15 03:14:00.468 AM`):**
  * **Process Chain:** `cmd.exe` -> `net.exe`
  * **Command Line:** `net localgroup administrators hacker /add`
  * **Action:** Elevated the newly created `hacker` account to the local `Administrators` group.

---

## 4. Event ID 4720 - User Account Created
**Description:** Event ID `4720` confirms that a new local user account was successfully created on the endpoint.

### SPL Query
```spl
source="windows_security_logs.csv" event_id=4720 user=rthompson 
| table _time, workstation, user, new_account, description
```

### Investigation Findings
* **Timestamp:** `2024-03-15 03:14:00.472 AM`
* **Creator Account:** `rthompson`
* **New Account Created:** `hacker`
* **Details:** Confirmed creation of the unauthorized backdoor account `hacker` on `WIN-FIN-001`.

---

## 5. Event ID 4732 - Member Added to Security-Enabled Local Group
**Description:** Event ID `4732` tracks additions of user accounts to privileged local security groups.

### SPL Query
```spl
source="windows_security_logs.csv" event_id=4732 user=rthompson 
| table _time, workstation, user, group, description
```

### Investigation Findings
* **Timestamp:** `2024-03-15 03:16:00.473 AM`
* **Target Group:** `Administrators`
* **Member Added:** `hacker` (added by `rthompson`)
* **Impact:** The backdoor account gained full local administrative control over `WIN-FIN-001`, ensuring persistent privileged access even if `rthompson`'s password is reset.

---

## 6. Key Observation
* Between `03:12:00 AM` and `03:16:00 AM`, the attacker leveraged elevated privileges on `rthompson` to establish a persistent administrative backdoor (`hacker`).
* Correlating process creation (`4688`) with account management logs (`4720` and `4732`) provides end-to-end proof of both the command execution and the resulting system-level account modification.

---

## 7. Evidence
![Special Privileges Assigned](../screenshots/08-Event-ID-4672-Special-Privileges.png)
![Net User and Localgroup Execution](../screenshots/09-Event-ID-4688-Net-User-Admin.png)
![Backdoor Account Created](../screenshots/10-Event-ID-4720-Account-Created.png)
![Added to Administrators Group](../screenshots/11-Event-ID-4732-Admin-Group.png)
