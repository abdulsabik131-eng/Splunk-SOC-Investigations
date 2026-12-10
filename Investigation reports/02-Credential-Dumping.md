# 02 - Credential Dumping Investigation

## 1. Objective
The objective of this investigation is to detect post-compromise credential harvesting activities on the compromised workstation (`WIN-FIN-001`) by analyzing Windows Process Creation events (`Event ID 4688`) in Splunk.

---

## 2. Event ID 4688 - Process Creation (Credential Dumping)
**Description:** Event ID `4688` tracks newly created processes, their parent processes, and command-line arguments, helping identify unauthorized execution of credential-dumping tools.

### SPL Query
```spl
source="windows_security_logs.csv" event_id=4688 (process_name="mimikatz.exe" OR process_name="procdump.exe")
| table timestamp, user, workstation, source_ip, parent_process, process_name, command_line, result
```

---

## 3. Investigation Findings

### A. Mimikatz Execution (Plaintext & Hash Harvesting)
* **Timestamp:** `2024-03-15 03:05:00 AM`
* **Compromised Account:** `ACEPTECH\rthompson`
* **Target Workstation & IP:** `WIN-FIN-001` (`10.10.2.101`)
* **Process Chain:** `cmd.exe` -> `mimikatz.exe`
* **Command Line:** `sekurlsa::logonpasswords`
* **Result:** `Success` — The attacker executed Mimikatz via Command Prompt to extract plaintext passwords, NTLM hashes, and Kerberos tickets from memory.

### B. LSASS Memory Dump via ProcDump
* **Timestamp:** `2024-03-15 03:08:00 AM` (3 minutes after Mimikatz execution)
* **Compromised Account:** `ACEPTECH\rthompson`
* **Target Workstation & IP:** `WIN-FIN-001` (`10.10.2.101`)
* **Process Chain:** `cmd.exe` -> `procdump.exe`
* **Command Line:** `-ma lsass.exe lsass.dmp`
* **Result:** `Success` — The attacker abused Sysinternals ProcDump (a legitimate administrative tool) to create a full memory dump (`lsass.dmp`) of the Local Security Authority Subsystem Service (`lsass.exe`) for offline credential extraction.

---

## 4. Key Observation
* Within **27 minutes** of the initial brute-force compromise (`02:37:18 AM`), the attacker escalated from initial access to active credential dumping on `WIN-FIN-001`.
* Using both **Mimikatz** and **ProcDump** indicates an attempt to maximize credential recovery while leveraging a signed Sysinternals binary (`procdump.exe`) to evade basic endpoint defenses.

---

## 5. Conclusion & Next Steps
* Credential harvesting was confirmed under the `rthompson` account on `WIN-FIN-001` (`10.10.2.101`).
* **Next Investigation Step:** Correlate `Event ID 4672` (Special Privileges Assigned) and subsequent `4688` / `4720` events to track privilege escalation and backdoor account creation.

---

## 6. Evidence
![MIMIKATZ](../screenshots/05-Event-ID-4688-mimikatz.png)
![PROCDUMP](../screenshots/06-Event-ID-4688-procdump.png)
![CREDENTIAL-DUMPING](../screenshots/07-Event-ID-4688-Credential-Dumping.png)
