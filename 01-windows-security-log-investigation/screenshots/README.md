# 📸 Investigation Evidence & Screenshots

This directory contains visual evidence and Splunk SPL query results captured during the **Windows Security Event Log Investigation**.

---

## 📋 Evidence Index

| Screenshot File | Event ID(s) | Investigation Focus / Description |
| :--- | :--- | :--- |
| `01-Event ID - 4625.png` | `4625` | Tracking failed logon attempts across Windows endpoints. |
| `02-Event ID - 4624.png` | `4624` | Identifying successful logon events and session types. |
| `03-Brute-force.png` | `4625` & `4624` | Correlation of high-frequency failed logins leading to potential brute-force activity. |
| `04-Event ID - 4672.png` | `4672` | Monitoring special privileges (Admin/System rights) assigned to new logons. |

---

## 📝 Status
* **Completed:** Authentication & Privilege Escalation analysis (`4625`, `4624`, `4672`).
