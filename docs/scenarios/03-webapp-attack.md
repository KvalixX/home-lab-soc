# Scenario 03 — Web Application Attacks on DVWA (SQLi & Web Shell Upload)

## Objective

Evaluate detection coverage across three web attack stages against Damn Vulnerable Web Application (DVWA): directory enumeration (`gobuster`), SQL injection enumeration and hash cracking (`sqlmap`), and unrestricted file upload of a PHP web shell, comparing Zeek, Suricata, and Wazuh File Integrity Monitoring (FIM).

## Environment

| Role | Hostname / Label | IP Address | Relevant Services / Tools |
|---|---|---|---|
| Attacker | `kali` | `10.0.2.4` | Gobuster v3.8.2, SQLMap v1.10.8 |
| Target | `Ubuntu-Desktop` (`UbuntuUser`, agent `001`) | `10.0.2.15` | Apache 2.4.66, MariaDB, DVWA (`security=low`), Wazuh Agent (`syscheck` realtime) |
| Monitoring | `Ubuntu-Server` | `10.0.2.3` | Zeek (`http.log`), Suricata (`eve.json`), Wazuh Manager |

## Observed Activity

1. **Application setup:** DVWA security level was set to `low`.
2. **Directory enumeration:** Gobuster scanned `http://10.0.2.15/dvwa/` using `directory-list-2.3-medium.txt` (`-x php`), discovering `login.php`, `setup.php`, `vulnerabilities/`, `config/`, etc.
3. **SQL injection & hash cracking:** SQLMap targeted `/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit` using an authenticated `PHPSESSID` cookie, enumerated databases (`dvwa`, `information_schema`), tables (`users`, `guestbook`, etc.), dumped `dvwa.users`, and cracked MD5 hashes via its built-in dictionary (`<cracked_dvwa_passwords>`).
4. **Web shell upload:** `shell.php` was uploaded via DVWA's File Upload module to `../../hackable/uploads/shell.php`.

```bash
# Kali — directory enumeration and SQLMap exploitation
gobuster dir -u http://10.0.2.15/dvwa/ -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x php
sqlmap -u "http://10.0.2.15/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --cookie="PHPSESSID=<SESSION>; security=low" --batch -D dvwa -T users --dump

# Ubuntu Server — Zeek HTTP log and Suricata alert verification
sudo cat /opt/zeek/logs/current/http.log | jq -c 'select(.id_orig_h=="10.0.2.4" and .id_resp_h=="10.0.2.15" and ((.uri // "") | contains("sqli")))' | tail -10
sudo grep '"event_type":"alert"' /var/log/suricata/eve.json | grep "10.0.2.15" | tail -20
```

## Available Telemetry

- **Zeek (`/opt/zeek/logs/current/http.log`):** Logged SQLMap HTTP GET requests (`user_agent: sqlmap/1.10.8#stable`, `status_code: 200`) and automatically appended `"tags":["HTTP::URI_SQLI"]` to SQL injection URIs.
- **Suricata (`/var/log/suricata/eve.json`):** Produced zero SQL injection alerts.
- **Wazuh FIM (`syscheck`):** Recorded `syscheck.md5_after: fc023fcacb27a7ad72d605c4e300b389`, `syscheck.gname_after: www-data`, and `syscheck.inode_after: 532351` for `/var/www/html/dvwa/hackable/uploads/shell.php`.

## Confirmed Detections

- **Zeek (`http.log`):** Natively tagged SQLMap URIs with `HTTP::URI_SQLI`.
- **Wazuh FIM (`syscheck`):** Triggered **rule `554`** (`File added to the system`, level `5`) in `realtime` mode upon `shell.php` creation.

## Investigation Findings

This scenario demonstrated defense-in-depth complementarity: Zeek surfaced the network-level SQL injection activity via `HTTP::URI_SQLI` where Suricata remained silent, while Wazuh FIM (`syscheck` realtime) detected the post-exploitation disk artifact (`shell.php`) with full MD5 hash and `www-data` ownership context.

## Detection Gaps

- Suricata triggered zero SQL injection alerts for these payloads in this configuration.
- Plaintext HTTP allowed Zeek URI inspection; HTTPS traffic without TLS decryption would blind `HTTP::URI_SQLI` tagging.
- Wazuh FIM detects file creation on disk but does not inspect file contents (e.g., via YARA) to classify `shell.php` as malicious.

## Background Noise

- Suricata `eve.json` logged `sid:9000001` (port scan threshold) and `sid:2221036` (`SURICATA HTTP Response excessive header repetition` on a `Wget/1.25.0` redirect to `login.php`), both unrelated to SQLMap.

## MITRE ATT&CK Mapping

- [T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) (Observed: SQLMap exploitation of DVWA; Confirmed Tag: Zeek `HTTP::URI_SQLI`; Gap: Suricata).
- [T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/) (Observed: `shell.php` upload; Confirmed Detection: Wazuh FIM rule `554`).

## Evidence References

1. [DVWA setup](../../evidence/screenshots/03-webapp-attack_00-dvwa-setup.png) — Security level set to `low`.
2. [Gobuster directory scan](../../evidence/screenshots/03-webapp-attack_02-attack-kali-gobuster.png) — Discovered PHP endpoints.
3. [SQLMap database enumeration](../../evidence/screenshots/03-webapp-attack_03-attack-kali-sqlmap-dbs.png) — Identified `dvwa` and `information_schema`.
4. [SQLMap table enumeration](../../evidence/screenshots/03-webapp-attack_04-attack-kali-sqlmap-tables.png) — Listed 5 tables in `dvwa`.
5. [SQLMap dump and hash cracking](../../evidence/screenshots/03-webapp-attack_05-attack-kali-sqlmap-dump-cracked.png) — Dumped `dvwa.users` and cracked MD5 hashes.
6. [Zeek `http.log` SQLi tag](../../evidence/screenshots/03-webapp-attack_06-detection-zeek-http-sqli-tag.png) — `HTTP::URI_SQLI` tags on SQLMap requests.
7. [Suricata SQLi signature gap](../../evidence/screenshots/03-webapp-attack_07-suricata-no-sqli-signature-gap.png) — Absence of SQLi alerts in `eve.json`.
8. [DVWA web shell upload](../../evidence/screenshots/03-webapp-attack_08-upload-webshell-success.png) — `shell.php` uploaded successfully.
9. [Wazuh FIM alert](../../evidence/screenshots/03-webapp-attack_09-detection-wazuh-fim-shell-upload.png) — Rule `554` (`realtime`) alert for `shell.php`.

## Lessons Learned

- Relying solely on signature-based IDS for web attacks leaves blind spots; protocol metadata (`http.log`) and host-based FIM (`syscheck`) provide critical overlapping visibility.
- DVWA PHP session cookies expire quickly, requiring re-authentication between automated runs.
