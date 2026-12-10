# 🛡️ Splunk SOC Investigations & Threat Hunting

A hands-on Security Operations Center (SOC) portfolio documenting end-to-end log analysis, incident reconstruction, and threat hunting using **Splunk Enterprise (SPL)**.

---

## 📁 Investigation Modules

### 1. Windows Security Event Log Investigation (`ACEPTECH` Intrusion)
Full incident response investigation reconstructing a multi-stage attack lifecycle—from initial brute-force compromise to credential dumping, persistence, C2 staging, lateral movement, and a follow-on password spraying campaign.

| Phase | Investigation Report | Event IDs Covered | Status |
| :--- | :--- | :--- | :--- |
| **01** | [Authentication & Brute-Force Investigation](Investigation%20reports/01-Authentication-Investigation.md) | `4625`, `4624` | ✅ Completed |
| **02** | [Credential Dumping Investigation](Investigation%20reports/02-Credential-Dumping.md) | `4688` (`mimikatz`, `procdump`) | ✅ Completed |
| **03** | [Privilege Escalation & Backdoor Creation](Investigation%20reports/03-Privilege-Escalation-and-Backdoor.md) | `4672`, `4688`, `4720`, `4732` | ✅ Completed |
| **04** | [Persistence Mechanisms & Payload Execution](Investigation%20reports/04-Persistence-Mechanisms.md) | `4688` (`schtasks`, `powershell`), `7045` | ✅ Completed |
| **05** | [C2 Tool Transfer & Lateral Movement](Investigation%20reports/05-C2-and-Lateral-Movement.md) | `4688` (`certutil`, `psexec`) | ✅ Completed |
| **06** | [Full Attack Timeline, MITRE ATT&CK Mapping & Remediation](Investigation%20reports/06-MITRE-ATTCK-Mapping-and-Full-Timeline.md) | End-to-End Summary & IoCs | ✅ Completed |

*(Upcoming modules: Web Server Attack Analysis & Email Phishing Log Investigation)*

---

## 🎯 Key SOC Skills Demonstrated
* **SIEM Log Analysis & SPL:** Writing custom Splunk Search Processing Language (`SPL`) queries using `stats`, `table`, `eval`, and field correlations to isolate malicious behavior from baseline activity.
* **Attack Lifecycle Reconstruction:** Correlating timestamps, logon sessions, and parent-child process trees (`cmd.exe` -> `mimikatz.exe` / `certutil.exe` / `psexec.exe`) to trace full intrusions.
* **Threat Intelligence & MITRE ATT&CK:** Mapping observed tactics and techniques (`T1110`, `T1003.001`, `T1136.001`, `T1053.005`, `T1543.003`, `T1105`, `T1021.002`) and extracting actionable Indicators of Compromise (IoCs).
* **Incident Response & Remediation:** Formulating host containment, account eradication, perimeter blocking, and detection engineering recommendations.

---

## 📸 Evidence & Privacy
* All query outputs and Splunk investigation screenshots are archived in the [`screenshots/`](screenshots/) directory.
* *Note: This project uses simulated enterprise security logs (`windows_security_logs.csv`) sanitized for educational and portfolio demonstration purposes.*

