# Authentication Investigation – Event ID 4625 & 4624

## 1. Objective

The objective of this investigation is to identify suspicious authentication activities by analysing failed and successful Windows logon events using Splunk.

## 2. Event ID 4625 – Failed Logon

**Description:** Event ID 4625 records unsuccessful login attempts on a Windows system.

### SPL Query

```spl
source="windows_security_logs.csv" event_id=4625
| stats count by source_ip,user
| where count > 10
| sort -count
| table source_ip,user,count
```

### Investigation Findings

- The account `rthompson` recorded 157 failed login attempts from `203.0.113.50`.
- The attempts showed an approximately 8-second interval, according to the initial investigation notes.
- This repeated pattern was identified as a possible brute-force attack.
- Other accounts also showed multiple failed attempts.
- The investigation notes identified `203.0.113.77` as another source associated with password-spray activity.

## Key Observation

### Key Observation
* A successful login (`4624`) following repeated failed attempts (`4625`) from the same source IP confirms a successful brute-force compromise of the `rthomson` account.
* **Brute-Force Window (Event ID 4625):** `2024-03-15 02:15:00 AM` to `02:35:48 AM` (approximately 20-minute brute-force burst before compromise).
* **Compromise Timestamp (Event ID 4624):** `2024-03-15 02:37:14 AM` to `02:37:18 AM` (3 successful logons occurring ~1 minute 26 seconds after the failed login burst stopped).


## 3. Event ID 4624 – Successful Logon

**Description:** Event ID 4624 records successful logon activity on a Windows system.

### Investigation Findings

- The investigation notes report a successful login for `rthompson`.
- The reported source IP was `203.0.113.50`.
- This source IP was also associated with the earlier failed login attempts.
- This sequence raises suspicion that the account may have been compromised.

### Correlation

The failed login activity (4625) and subsequent successful login activity (4624) were correlated using the account and source IP.

### Key Observation

A successful login following repeated failed attempts from the same source is suspicious and requires validation using timestamps, Logon Type and Logon ID.

## 4. Conclusion

The investigation identified suspicious authentication activity involving the `rthompson` account.

The repeated failed login attempts followed by a reported successful login from the same source IP indicate a possible account compromise.

Further investigation of privileged activity and process execution is required to understand the extent of the incident.

## Evidence

![Event ID 4625 – Failed Logon Results](../screenshots/01-Event%20ID%20-%204625.png)
![Event ID 4624 – Successful Logon Results](../screenshots/02-Event%20ID%20-%204624.png)
![Brute-Force attack attempt](../screenshots/03-Brute-force.png)
