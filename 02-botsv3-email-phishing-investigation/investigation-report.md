# BOTSv3 Email Phishing Investigation — Full Story (Screenshots 01–23)

**Dataset:** Splunk BOTSv3 (Boss of the SOC v3)
**Scenario:** Email phishing investigation
**Index:** `botsv3`
**Date investigated:** 2026-12-29

## Verdict
**Timeline:** 2018-08-20 15:18:17 IST / 09:48:17 UTC — phishing email received; incident unfolded through 17:29:34 IST / 11:59:34 UTC (SYSTEM-level C2).

A phishing email impersonating IT compromised Bruce Gist's account. The attacker used Bruce's OneDrive to share a malicious shortcut file through an anonymous link. The file executed on three Windows hosts and connected to a command-and-control server. A Linux server was also compromised with a reverse shell to the same attacker IP.

## Timeline (2018-08-20)
**Timeline:** 2018-08-20 15:18:17–17:29:34 IST / 09:48:17–11:59:34 UTC — full incident, chronological order below.

All times below are from the logs. Screenshot times are IST (UTC+5:30); UTC = IST minus 5:30.

| Time (IST) | Time (UTC) | Event |
|---|---|---|
| 15:18:17 | 09:48:17 | Phishing email from it@frothly.com received |
| 15:18:53 | 09:48:53 | Bruce Gist clicked the link |
| 15:19:00 | 09:49:00 | Bruce Gist normal login (73.109.163.71) |
| 15:21:09 | 09:51:09 | Attacker logged in as bgist from 104.207.83.63 |
| 15:26:38 | 09:56:38 | Attacker browsed Bruce's OneDrive (NaenaraBrowser fingerprint) |
| 15:27:33 | 09:57:33 | BRUCE BIRTHDAY HAPPY HOUR PICS.lnk uploaded |
| 15:28:02 | 09:58:02 | Anonymous sharing link created |
| 15:28:40 | 09:58:40 | "Wild Birthday Extravaganza!!!" mail sent from bgist to allhands and employees, delivered |
| 15:29:04 onwards | 09:59:04 onwards | Anonymous link used 11 times, 7 unique IPs |
| 15:29:48–15:31:44 | 09:59:48–10:01:44 | Encoded PowerShell executed on BSTOLL-L, ABUNGST-L, FYODOR-L |
| 15:30:00 | 10:00:00 | Symantec deleted the .lnk on BGIST-L (Backdoor.PsEmpire) |
| 16:37 onwards | 11:07 onwards | C2 beaconing to 45.77.53.176:443 (Sysmon EventID 3, 4,920 events) |
| 16:44:24 | 11:14:24 | Linux host hoth: tomcat8 reverse shell first seen |
| 17:29:34 | 11:59:34 | Fyodor PowerShell running as NT AUTHORITY\SYSTEM (Cisco NVM) |

## Story
**Timeline:** 2018-08-20 15:18:17 IST / 09:48:17 UTC onwards — stages below are in chronological order.

### 1. Phishing and account takeover (screenshots 01–08)
**Timeline:** 2018-08-20 15:18:17–15:21:09 IST / 09:48:17–09:51:09 UTC — phishing email, Bruce's click, attacker login as bgist.

The attacker sent a fake Outlook quarantine email from it@frothly.com (real domain: froth.ly) to four employees. Bruce Gist clicked within a minute. About three minutes after the email, the attacker logged in as bgist from 104.207.83.63. No endpoint execution was found for Bruce at this stage; this was credential phishing. Bruce's account was later disabled by admin.

#### 1.1 Shortlisting Suspicious Email Senders
**Timeline:** 2018-08-20 15:18:17 IST / 09:48:17 UTC — the phishing email under investigation was received.

I started with the BOTSv3 dataset and looked at the email logs. The goal was to find which sender looked suspicious. A search in `stream:smtp` was used to list senders and rank them by event count. From this shortlist, I identified the suspicious sender for deeper investigation.

![Sender Shortlist](screenshots/01-sender-shortlist.png)

#### 1.2 Identifying Recipients and Subject
**Timeline:** 2018-08-20 15:18:17 IST / 09:48:17 UTC — phishing email delivered to four recipients.

Next, I checked who received the email and what the subject was. Four recipients were found: jberman, abungstein, bstoll, and bgist. The subject was:

> "RE: Frothly IT: Your Outlook Web Access Settings"

![Recipients and Subject](screenshots/02-recipients-subject.png)

#### 1.3 Exploring Available Sourcetypes
**Timeline:** 2018-08-20 15:18:17 IST / 09:48:17 UTC onwards — sourcetypes covering the phishing event and follow-on activity.

To understand what data was available, I listed the sourcetypes in the index. This helped me choose the right logs for the next steps, including `stream:smtp`, `stream:http`, `WinEventLog`, and `o365:management:activity`.

![Sourcetypes](screenshots/03-sourcetypes.png)

#### 1.4 Extracting SMTP Fields
**Timeline:** 2018-08-20 15:18:17 IST / 09:48:17 UTC — SMTP record of the phishing email.

I extracted useful SMTP fields to understand the email flow. This showed the sender `it@frothly.com`, the recipient `bgist@froth.ly`, and confirmed the email was delivered to Bruce Gist.

![SMTP Rex Table](screenshots/04-smtp-rex-table.png)

#### 1.5 Reading the Mail Body
**Timeline:** 2018-08-20 15:18:17 IST / 09:48:17 UTC — phishing mail body with the fake quarantine link.

The mail body showed a fake Outlook quarantine message. It asked the user to click a link to review a message about a salary increase. The real company domain is `froth.ly`, but the sender domain was `frothly.com`, which is a lookalike domain. This confirmed the email was phishing. Both the Accept and Deny links in the mail carried the same `rid` value — a per-recipient tracking ID — so either click would identify/track the recipient; the mail also contained a hidden tracking pixel.

![Mail Body](screenshots/05-mail-body-rid.png)

#### 1.6 Bruce Clicked the Link
**Timeline:** 2018-08-20 15:18:53 IST / 09:48:53 UTC — Bruce Gist clicked the phishing link (36 seconds after receipt).

Syslog data showed that Bruce Gist clicked the link shortly after receiving the email. The user agent shows a Windows 10 system using Edge. This confirms Bruce interacted with the phishing email.

![Syslog Click](screenshots/06-syslog-click.png)

#### 1.7 Attacker Login as Bruce
**Timeline:** 2018-08-20 15:19:00 IST / 09:49:00 UTC — Bruce's normal login; 15:21:09 IST / 09:51:09 UTC — attacker login as bgist from 104.207.83.63.

After the click, I checked the Office 365 activity logs for Bruce's account. Bruce's normal login was from `73.109.163.71`. A later login was from `104.207.83.63`, which was the attacker. This shows the attacker used Bruce's stolen credentials.

![Attacker Login](screenshots/07-attacker-login.png)

#### 1.8 Account Disabled
**Timeline:** After 2018-08-20 15:21:09 IST / 09:51:09 UTC — Bruce's account disabled by admin following the attacker login.

Later logs show Bruce's account was disabled by an admin. This was likely a response action after the compromise was detected.

![Account Disabled](screenshots/08-account-disabled.png)

### 2. OneDrive reconnaissance and malicious upload
**Timeline:** 2018-08-20 15:26:38–15:28:02 IST / 09:56:38–09:58:02 UTC — attacker browsed OneDrive, uploaded the .lnk, created anonymous link.

Using Bruce's account, the attacker browsed his OneDrive with a NaenaraBrowser / ko-KP user agent, created the Birthday Pictures folder with decoy beer photos, and uploaded BRUCE BIRTHDAY HAPPY HOUR PICS.lnk. Seconds later an anonymous sharing link was created.

SPL:
```spl
index=botsv3 sourcetype="o365:management:activity" ClientIP="104.207.83.63" UserId="bgist@froth.ly"
| table _time, Operation, SourceRelativeUrl, SourceFileName, UserAgent
| sort _time
```

![OneDrive Attacker Recon](screenshots/09-onedrive-attacker-recon.png)

![OneDrive Malicious Upload](screenshots/10-onedrive-malicious-upload.png)

### 3. Anonymous link blast radius
**Timeline:** 2018-08-20 15:28:40 IST / 09:58:40 UTC — "Wild Birthday Extravaganza!!!" mail delivered; 15:29:04 IST / 09:59:04 UTC onwards — anonymous link used 11 times from 7 IPs.

38 seconds after creating the link, the attacker sent a "Wild Birthday Extravaganza!!!" email from Bruce's account to allhands@froth.ly and individual employees including fyodor, abungstein, bstoll and ghoppy. The mail was delivered. This is how the link reached other users. The anonymous link was then used 11 times from 7 unique IP addresses. Two sessions were authenticated (bstoll@froth.ly, bgist@froth.ly); the rest appeared anonymous.

SPL:
```spl
index=botsv3 (sourcetype="ms:o365:reporting:messagetrace" OR sourcetype="stream:smtp") "bgist@froth.ly" earliest="08/20/2018:15:25:00" latest="08/20/2018:15:35:00"
| table _time, sourcetype, SenderAddress, RecipientAddress, Subject, Status
| sort _time
```

![Wild Birthday Email Trace](screenshots/23-wild-birthday-mail.png)

SPL:
```spl
index=botsv3 sourcetype="o365:management:activity" "BRUCE BIRTHDAY HAPPY HOUR PICS.lnk" Operation=AnonymousLinkUsed
| table _time, Operation, UserId, ClientIP, SourceFileName
| sort _time
```

SPL:
```spl
index=botsv3 sourcetype="o365:management:activity" "BRUCE BIRTHDAY HAPPY HOUR PICS.lnk" Operation=FileAccessed
| table _time, Operation, UserId, ClientIP
| sort _time
```

![Anonymous Link Blast Radius](screenshots/11-anonymous-link-blast-radius.png)

![OneDrive File Accessed](screenshots/12-onedrive-file-accessed.png)

### 4. Antivirus blocked one host, three hosts executed
**Timeline:** 2018-08-20 15:29:48–15:31:44 IST / 09:59:48–10:01:44 UTC — encoded PowerShell executed on BSTOLL-L, ABUNGST-L, FYODOR-L; 15:30:00 IST / 10:00:00 UTC — Symantec deleted the .lnk on BGIST-L.

Symantec detected the .lnk as Backdoor.PsEmpire and deleted it on BGIST-L. On BSTOLL-L, ABUNGST-L and FYODOR-L the shortcut executed through Edge (browser_broker.exe) and launched hidden encoded PowerShell.

SPL:
```spl
index=botsv3 sourcetype="symantec:ep:risk:file" "BRUCE BIRTHDAY HAPPY HOUR PICS.lnk"
| table _time, _raw
| sort _time
```

SPL:
```spl
index=botsv3 host="ABUNGST-L" sourcetype="WinEventLog" EventCode=4688 earliest="08/20/2018:15:25:00" latest="08/20/2018:15:35:00"
| table _time, EventCode, Creator_Process_Name, New_Process_Name
| sort _time
```

SPL:
```spl
index=botsv3 host="BSTOLL-L" sourcetype="WinEventLog" EventCode=4688 "powershell.exe"
```

SPL:
```spl
index=botsv3 "-noP -sta -w 1 -enc" sourcetype=WinEventLog
| table _time, host, process_name, parent_process_name, command_line
```

![Symantec AV Blocked](screenshots/13-symantec-av-blocked.png)

![ABUNGST-L Process Execution](screenshots/14-abungst-process-execution.png)

![Encoded PowerShell Payload](screenshots/15-encoded-powershell-payload.png)

![All Compromised Hosts](screenshots/16-all-compromised-hosts.png)

### 5. C2 discovery and beaconing
**Timeline:** 2018-08-20 16:37 IST / 11:07 UTC onwards — C2 beaconing to 45.77.53.176:443 (Sysmon EventID 3, 4,920 events).

Decoding the encoded PowerShell command revealed a PowerShell Empire stager pointing to https://45.77.53.176:443 with the staging URI /admin/get.php. Hunting this IP across the index showed 21,093 events across 15 sourcetypes. Sysmon EventID 3 showed 4,920 outbound connections to 45.77.53.176:443 from the compromised hosts, confirming active C2 beaconing.

SPL:
```spl
index=botsv3 "45.77.53.176"
| stats count by sourcetype
```

SPL:
```spl
index=botsv3 "45.77.53.176" sourcetype=XmlWinEventLog EventID=3
| table _time host SourceIp SourcePort DestinationIp DestinationPort processid
```

![C2 IP Sourcetype Overview](screenshots/17-c2-ip-sourcetype-overview.png)

![Windows C2 Beaconing Sysmon](screenshots/18-windows-c2-beaconing-sysmon.png)

### 6. Privilege escalation to SYSTEM
**Timeline:** 2018-08-20 17:29:34 IST / 11:59:34 UTC — Fyodor PowerShell running as NT AUTHORITY\SYSTEM (Cisco NVM).

Cisco NVM telemetry for FYODOR-L (192.168.70.186) showed PowerShell communicating with 45.77.53.176:443 running as NT AUTHORITY\SYSTEM, with WmiPrvSE.exe and svchost.exe as parents — privilege escalation from the standard user context.

SPL:
```spl
index=botsv3 sourcetype="syslog" source="cisconvmflowdata" "45.77.53.176" "192.168.70.186" earliest="08/20/2018:17:29:30" latest="08/20/2018:17:39:40"
| table _time, liuid, pa, pn, ppn, sa, da, dp
| sort _time
```

![Cisco NVM Privilege Escalation](screenshots/19-cisco-nvm-privilege-escalation.png)

### 7. Linux server compromise (hoth)
**Timeline:** 2018-08-20 16:44:24 IST / 11:14:24 UTC — Linux host hoth tomcat8 reverse shell first seen, to 45.77.53.176:8088 (note: this stage overlaps the Windows C2 beaconing in section 5 and was confirmed after the SYSTEM escalation in section 6).

Cisco ASA logs showed an outbound TCP connection to 45.77.53.176:8088 from internal server 192.168.9.30 (hoth), transferring 1,140,885 bytes over about 15 minutes. Linux process snapshots showed the tomcat8 user running a netcat named-pipe reverse shell to the same IP, and a post-exploitation binary named colonelnew.

SPL:
```spl
index=botsv3 "45.77.53.176" sourcetype="cisco:asa"
```

SPL:
```spl
index=botsv3 sourcetype="ps" host="hoth" "45.77.53.176"
```

SPL:
```spl
index=botsv3 sourcetype="ps" host="hoth" "45.77.53.176"
| multikv forceheader=1
| search USER="tomcat8"
| stats earliest(_time) as First_Seen, latest(_time) as Last_Seen, count by host, USER, PID, COMMAND, ARGS
| convert ctime(First_Seen) ctime(Last_Seen)
| table host, USER, PID, COMMAND, ARGS, First_Seen, Last_Seen, count
```

![Cisco ASA C2 Exfiltration](screenshots/20-cisco-asa-c2-exfiltration.png)

![Linux Hoth Netcat Shell](screenshots/21-linux-hoth-netcat-shell.png)

![Linux Hoth PS Summary](screenshots/22-linux-hoth-ps-summary.png)

## Indicators
**Timeline:** 2018-08-20 15:18:17–17:29:34 IST / 09:48:17–11:59:34 UTC — indicators observed across the full incident.

- Sender: it@frothly.com, sender/C2 IP 45.77.53.176
- Attacker login IP: 104.207.83.63
- Malicious file: BRUCE BIRTHDAY HAPPY HOUR PICS.lnk (Backdoor.PsEmpire)
- C2: 45.77.53.176:443 (/admin/get.php), 45.77.53.176:8088 (Linux)
- Compromised hosts: BSTOLL-L, ABUNGST-L, FYODOR-L, hoth; blocked: BGIST-L
- Phishing sender: `it@frothly.com`
- Lookalike domain: `frothly.com`
- Real domain: `froth.ly`
- Victim: Bruce Gist (`bgist@froth.ly`)
- Bruce normal login IP: `73.109.163.71`
- Attacker login IP: `104.207.83.63`

## Response
**Timeline:** After 2018-08-20 15:21:09 IST / 09:51:09 UTC — Bruce's account disabled by admin; further response below.

Bruce's account was disabled by admin. In a real SOC, next steps would be isolating BSTOLL-L, ABUNGST-L, FYODOR-L and hoth, blocking 45.77.53.176 and 104.207.83.63, resetting affected passwords, and hunting for the same .lnk and encoded PowerShell pattern across all endpoints.

## What I Learned
**Timeline:** Investigation of the 2018-08-20 15:18:17 IST / 09:48:17 UTC phishing incident, end to end (screenshots 01–23).

This investigation showed how a simple phishing email can lead to account compromise. The key steps were checking the sender, confirming the lookalike domain, tracing the click, and comparing normal and attacker logins. It also showed how one compromised account can be used to spread malware through OneDrive anonymous links, execute on multiple hosts, beacon to C2, escalate to SYSTEM, and compromise a Linux server.
