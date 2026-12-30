# BOTSv3 Email Phishing Investigation — Full Story

## Verdict
A phishing email impersonating IT compromised Bruce Gist's account. The attacker used Bruce's OneDrive to share a malicious shortcut file through an anonymous link. The file executed on three Windows hosts and connected to a command-and-control server. A Linux server was also compromised with a reverse shell to the same attacker IP.

## Timeline (2018-08-20)
All times below are from the logs. Screenshot times are IST (UTC+5:30); UTC = IST minus 5:30.

| Time (IST) | Time (UTC) | Event |
|---|---|---|
| 15:18:17 | 09:48:17 | Phishing email from it@frothly.com received |
| 15:18:53 | 09:48:53 | Bruce Gist clicked the link |
| 15:21:09 | 09:51:09 | Attacker logged in as bgist from 104.207.83.63 |
| 15:26:38 | 09:56:38 | Attacker browsed Bruce's OneDrive (NaenaraBrowser fingerprint) |
| 15:27:33 | 09:57:33 | BRUCE BIRTHDAY HAPPY HOUR PICS.lnk uploaded |
| 15:28:02 | 09:58:02 | Anonymous sharing link created |
| 15:28:40 | 09:58:40 | "Wild Birthday Extravaganza!!!" mail sent from bgist to allhands and employees, delivered |
| 15:29:04 onwards | 09:59:04 onwards | Anonymous link used 11 times, 7 unique IPs |
| 15:30:00 | 10:00:00 | Symantec deleted the .lnk on BGIST-L (Backdoor.PsEmpire) |
| 15:29:48–15:31:44 | 09:59:48–10:01:44 | Encoded PowerShell executed on BSTOLL-L, ABUNGST-L, FYODOR-L |
| 16:37 onwards | 11:07 onwards | C2 beaconing to 45.77.53.176:443 (Sysmon EventID 3, 4,920 events) |
| 16:44:24 | 11:14:24 | Linux host hoth: tomcat8 reverse shell first seen |
| 17:29:34 | 11:59:34 | Fyodor PowerShell running as NT AUTHORITY\SYSTEM (Cisco NVM) |

## Story

### 1. Phishing and account takeover
The attacker sent a fake Outlook quarantine email from it@frothly.com (real domain: froth.ly) to four employees. Bruce Gist clicked within a minute. About three minutes after the email, the attacker logged in as bgist from 104.207.83.63. No endpoint execution was found for Bruce at this stage; this was credential phishing. Bruce's account was later disabled by admin.

Evidence: screenshots 01–08 (sender shortlist, recipients, mail body, click, attacker login, account disabled).

### 2. OneDrive reconnaissance and malicious upload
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
Cisco NVM telemetry for FYODOR-L (192.168.70.186) showed PowerShell communicating with 45.77.53.176:443 running as NT AUTHORITY\SYSTEM, with WmiPrvSE.exe and svchost.exe as parents — privilege escalation from the standard user context.

SPL:
```spl
index=botsv3 sourcetype="syslog" source="cisconvmflowdata" "45.77.53.176" "192.168.70.186" earliest="08/20/2018:17:29:30" latest="08/20/2018:17:39:40"
| table _time, liuid, pa, pn, ppn, sa, da, dp
| sort _time
```

![Cisco NVM Privilege Escalation](screenshots/19-cisco-nvm-privilege-escalation.png)

### 7. Linux server compromise (hoth)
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
- Sender: it@frothly.com, sender/C2 IP 45.77.53.176
- Attacker login IP: 104.207.83.63
- Malicious file: BRUCE BIRTHDAY HAPPY HOUR PICS.lnk (Backdoor.PsEmpire)
- C2: 45.77.53.176:443 (/admin/get.php), 45.77.53.176:8088 (Linux)
- Compromised hosts: BSTOLL-L, ABUNGST-L, FYODOR-L, hoth; blocked: BGIST-L

## Response
Bruce's account was disabled by admin. In a real SOC, next steps would be isolating BSTOLL-L, ABUNGST-L, FYODOR-L and hoth, blocking 45.77.53.176 and 104.207.83.63, resetting affected passwords, and hunting for the same .lnk and encoded PowerShell pattern across all endpoints.
