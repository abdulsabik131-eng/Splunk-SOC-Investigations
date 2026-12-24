# BOTSv3 Email Phishing Investigation

## Verdict

A phishing email from `it@frothly.com` targeted 4 employees. Bruce Gist clicked the link, his password was stolen, and the attacker logged in from a different IP. The admin disabled the account.

## Timeline (2018-08-20)

Splunk shows time in IST. Log fields use UTC. IST = UTC + 5:30.

| Event | UTC | IST |
|---|---|---|
| Phishing mail arrived | 09:48:17 | 15:18:17 |
| Bruce Gist clicked the link | 09:48:53 | 15:18:53 |
| Bruce normal login (his own IP) | 09:50:17 | 15:20:17 |
| Attacker login from 104.207.83.63 | 09:51:09 | 15:21:09 |

Mail to attacker login: only 2 minutes 52 seconds.

## 1. Shortlist from Message Trace

I started with Microsoft Office 365 message trace logs and checked all sender addresses to find a suspicious sender.

The company domain is `froth.ly`. One sender was `it@frothly.com` — a lookalike domain with a small change, made to look like the real IT team. This was my first clue.

![01-sender-shortlist](screenshots/01-sender-shortlist.png)

## 2. Recipients and Subject

I filtered `frothly.com` and took time, FromIP, ToIP, subject, status and recipient address.

The mail went to 4 users, with copies to an EC2 mail server. The subject was "Quarentined email" — "Quarantined" is spelled wrong. That spelling mistake was another clue.

![02-recipients-subject](screenshots/02-recipients-subject.png)

## 3. Which Log Types Have This Domain?

I filtered `frothly.com` and checked which sourcetypes contain it: message trace, `stream:smtp`, syslog and Symantec traffic.

![03-sourcetypes](screenshots/03-sourcetypes.png)

## 4. SMTP Content with rex

The `stream:smtp` events are in JSON format inside `_raw`, so fields do not show directly in a table. I used `rex field=_raw` to extract only the data I need and showed it in a table.

![04-smtp-rex-table](screenshots/04-smtp-rex-table.png)

## 5. Mail Body: Same Link for Accept and Deny

In the mail body, ACCEPT and DENY both point to the same `rid` link. Whichever one the user clicks, the same thing happens and data goes to the attacker. This confirms the mail is suspicious.

Each user got a different `rid`, so the attacker can find which user clicked.

![05-mail-body-rid](screenshots/05-mail-body-rid.png)

## 6. Who Clicked? Syslog

I checked syslog for `frothly.com`. Bruce Gist clicked the link within about a minute of the mail arriving. This is confirmed in the syslog flow record.

![06-syslog-click](screenshots/06-syslog-click.png)

## 7. Attacker Login and Response

After the click, the user entered his password and the attacker got it. In the Azure AD sign-in logs, a successful login as Bruce Gist came from a different IP, `104.207.83.63`, about 3 minutes after the mail arrived. The timeline confirms the attacker used the stolen password.

![07-attacker-login](screenshots/07-attacker-login.png)

Later, the administrator disabled the user account as incident response. Sign-in then failed with "User account is disabled."

![08-account-disabled](screenshots/08-account-disabled.png)

## IOCs

| Type | Value |
|---|---|
| Sender | it@frothly.com |
| Domain | frothly.com |
| Mail source IP | 45.77.53.176 |
| Attacker login IP | 104.207.83.63 |
| Victim | bgist@froth.ly (Bruce Gist) |
| Subject | Quarentined email |

## What I Learned

- Start from message trace to shortlist, then go deep into SMTP content.
- One clue is not enough; the evidence chain confirms phishing.
- JSON fields inside `_raw` may not be extracted; `rex` can extract them.
- Check time zones (UTC vs IST) before building the timeline.
