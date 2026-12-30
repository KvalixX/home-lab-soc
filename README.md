<div align="center">

# Home Lab SOC

**Host & Network Security Monitoring, Detection Engineering, and Incident Triage with Wazuh, Suricata, and Zeek**

[![Wazuh](https://img.shields.io/badge/Wazuh-SIEM_%26_FIM-005571?logo=wazuh&logoColor=white)](https://wazuh.com/)
[![Suricata](https://img.shields.io/badge/Suricata-IDS-EF3B2D?logo=suricata&logoColor=white)](https://suricata.io/)
[![Zeek](https://img.shields.io/badge/Zeek-NSM-777BB4?logo=zeek&logoColor=white)](https://zeek.org/)
[![MITRE ATT%26CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-000000?logo=mitre&logoColor=white)](https://attack.mitre.org/)

*A personal cybersecurity laboratory demonstrating controlled attack simulation, custom detection rule authoring, multi-layer telemetry correlation, and honest gap analysis across 7 MITRE ATT&CK scenarios.*

</div>

---

## Project Overview

**Home Lab SOC** is an isolated three-VM security operations laboratory built to practice the core workflow of a Tier 1/Tier 2 SOC analyst: generating controlled adversary activity, validating host and network telemetry, writing custom detection rules, investigating alerts, and documenting blind spots.

Rather than claiming comprehensive detection coverage, this project documents **confirmed alerts**, **passive protocol telemetry**, and **observed detection gaps**—illustrating why signature-based IDS (Suricata), network metadata logging (Zeek), and host-based SIEM/FIM (Wazuh) complement each other in a defense-in-depth architecture. All monitoring in this lab is passive (alerting and logging only; no automated prevention is active).

## Architecture Overview

```mermaid
flowchart TB
    subgraph Lab["Isolated VirtualBox Lab (10.0.2.0/24)"]
        direction LR
        Kali["Attacker VM: Kali Linux (10.0.2.4)<br/>Hydra · Nmap · Gobuster · SQLMap<br/>smbclient · Metasploit · dnscat2"]
        Desktop["Target VM: Ubuntu Desktop (10.0.2.15)<br/>OpenSSH · Apache/DVWA · Samba<br/>Wazuh Agent (001): journald/auth.log + syscheck FIM"]
        Segment(("Shared Lab Network<br/>10.0.2.0/24"))

        Kali -->|"Simulated attack traffic"| Segment
        Segment -->|"Target services"| Desktop
    end

    subgraph Server["Monitoring VM: Ubuntu Server (10.0.2.3)"]
        Wazuh["Wazuh Manager & Dashboard<br/>SIEM Rules (100100, 554, 5402)"]
        Suricata["Suricata IDS (enp0s3)<br/>eve.json · ET + Custom SID 9000001"]
        Zeek["Zeek NSM (enp0s3)<br/>conn.log · http.log · smb_files.log · dns.log"]
    end

    Desktop -->|"Host & FIM telemetry (encrypted agent channel)"| Wazuh
    Segment -.->|"Passive packet capture (enp0s3)"| Suricata
    Segment -.->|"Passive packet capture (enp0s3)"| Zeek

    Analyst["SOC Analyst Investigation Workflow<br/>Alert Triage → Log Correlation → Gap Documentation"]
    Wazuh --> Analyst
    Suricata --> Analyst
    Zeek --> Analyst
```

**Network Boundary Note:** Passive network inspection by Suricata and Zeek on `Ubuntu-Server` (`enp0s3`) depends on VirtualBox network visibility. Unicast traffic between `kali` and `Ubuntu-Desktop` is only observed if exposed on the monitored segment.

## Technology Stack

| Category | Component | Role in Lab |
|---|---|---|
| **SIEM / FIM** | [Wazuh](https://wazuh.com/) | Host log ingestion (`journald`, `auth.log`), file integrity monitoring (`syscheck`), custom rule `100100` |
| **Signature IDS** | [Suricata](https://suricata.io/) | Packet inspection (`eve.json`), Emerging Threats rules, custom scan rule `9000001` |
| **Network Monitoring** | [Zeek](https://zeek.org/) | Protocol parsing & metadata (`conn.log`, `http.log`, `smb_files.log`, `dns.log`) |
| **Targets** | [DVWA](https://github.com/digininja/DVWA), [Samba](https://www.samba.org/), OpenSSH | Intentionally vulnerable web app, SMB file share, and SSH service |
| **Simulation Tools** | Hydra, Nmap, Gobuster, SQLMap, `linpeas`, `smbclient`, Metasploit, `dnscat2` | Controlled adversary emulation from Kali Linux and local target |
| **Frameworks** | [MITRE ATT&CK](https://attack.mitre.org/), [GTFOBins](https://gtfobins.github.io/) | Technique mapping and `sudo find` privilege escalation reference |

## Scenario Summaries

| # | Scenario | MITRE ATT&CK | Primary Confirmed Signal / Telemetry | Investigation Report |
|---|---|---|---|---|
| **01** | SSH Brute Force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | **Alert:** Wazuh custom rule `100100` (level 10) + `/var/log/auth.log` | [01-ssh-bruteforce.md](docs/scenarios/01-ssh-bruteforce.md) |
| **02** | Nmap SYN Scan | [T1046](https://attack.mitre.org/techniques/T1046/) | **Alert:** Suricata SID `9000001` · **Telemetry:** Zeek `conn.log` (`REJ`/`Sr`) | [02-nmap-recon.md](docs/scenarios/02-nmap-recon.md) |
| **03** | DVWA Web Attacks | [T1190](https://attack.mitre.org/techniques/T1190/), [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | **Tag:** Zeek `HTTP::URI_SQLI` · **Alert:** Wazuh FIM `554` (`shell.php`) | [03-webapp-attack.md](docs/scenarios/03-webapp-attack.md) |
| **04** | Privilege Escalation & Cron | [T1548.003](https://attack.mitre.org/techniques/T1548/003/), [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | **Alert:** Wazuh `5402` (`sudo`) · **Gap:** `/etc/crontab` FIM missed | [04-privesc-persistence.md](docs/scenarios/04-privesc-persistence.md) |
| **05** | Lateral Movement via SMB | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | **Telemetry:** Zeek `smb_files.log` (`SMB::FILE_OPEN`) · **Gap:** Suricata | [05-lateral-movement-smb.md](docs/scenarios/05-lateral-movement-smb.md) |
| **06** | C2 Simulation (Metasploit) | [T1071](https://attack.mitre.org/techniques/T1071/), [T1105](https://attack.mitre.org/techniques/T1105/) | **Telemetry:** Zeek `conn.log` (`139.7s`, `496`/`432` bytes) + `ss -tnp` | [06-c2-simulation.md](docs/scenarios/06-c2-simulation.md) |
| **07** | Encrypted DNS Tunneling | [T1048.001](https://attack.mitre.org/techniques/T1048/001/), [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | **Telemetry:** Zeek `dns.log` (`140` queries, `MX`/`TXT`/`CNAME`) | [07-dns-tunneling.md](docs/scenarios/07-dns-tunneling.md) |

## Key Investigation Findings

- **Alerting vs. Passive Telemetry:** Wazuh (`100100`, `554`, `5402`) and Suricata (`9000001`) produced direct alerts where rules matched. In Scenarios 02, 03, 05, 06, and 07, Zeek provided structured protocol telemetry (`conn.log`, `http.log`, `smb_files.log`, `dns.log`) that surfaced forensic indicators—though only `http.log` (`HTTP::URI_SQLI`) included an automated tag, while `conn.log`, `smb_files.log`, and `dns.log` required analyst queries to interpret.
- **Signature IDS Blind Spots:** Suricata did not trigger specific alerts for DVWA SQLi payloads, authenticated SMB file transfers using valid credentials, a custom unsigned Meterpreter ELF on `4444/tcp`, or encrypted `dnscat2` DNS tunneling.
- **Host FIM Blind Spot:** In Scenario 04, Wazuh `syscheck` failed to alert on `/etc/crontab` modification despite `/etc` being in scope, and `wazuh-syscheckd` was observed stopping silently after VM reboots—highlighting the need for `auditd` syscall logging and explicit daemon health checks.

## Detection Limitations

- **Passive Monitoring Only:** No automated prevention (Wazuh Active Response or `iptables` drop rules) is enabled; `iptables -L -n` confirmed default `ACCEPT` policies.
- **Threshold Evasion:** Static thresholds (Wazuh `100100`: 5 failures / 60s; Suricata `9000001`: 20 SYN / 10s) can be bypassed by low-and-slow attacks.
- **Encryption & Flushing Latency:** Zeek HTTP URI inspection (`HTTP::URI_SQLI`) requires plaintext HTTP or TLS decryption, and long-lived C2 sessions are only written to `conn.log` upon closure or log rotation/restart.
- **Operational Friction:** `dnscat2` required a Ruby `Bignum`/`Integer` compatibility patch (`sed`); PHP 8.5 caused `mysqli` exceptions in DVWA; expired DVWA session cookies invalidated SQLMap runs unless refreshed immediately prior.

## MITRE ATT&CK Coverage

Tested techniques span **Initial Access**, **Persistence**, **Privilege Escalation**, **Credential Access**, **Discovery**, **Lateral Movement**, **Command and Control**, and **Exfiltration**. Coverage is partial and strictly scoped to the tested lab tools.

See the full technique-by-technique matrix—distinguishing **observed activity**, **confirmed detections**, **available telemetry**, and **documented gaps**—in [docs/mitre-attack-coverage.md](docs/mitre-attack-coverage.md).

## SOC Dashboard & Detection Highlights

Selected highlights from the 38 evidence screenshots across Wazuh, Suricata, and Zeek (full evidence sets remain linked inside each scenario report):

### 1. Wazuh Alert View — Custom Rule `100100` (Scenario 01)
![Wazuh Custom Rule 100100 Alert](evidence/screenshots/01-ssh-bruteforce_03-detection-wazuh-alert.png)
*Wazuh Dashboard Document Details alert view showing a level-10 alert from custom rule `100100` (`5+ failed logins in 60s from same source`), mapped to MITRE ATT&CK `T1110` with correlated `previous_output` SSH failures.*

### 2. Suricata Custom Threshold Rule `9000001` — Nmap SYN Scan (Scenario 02)
![Suricata Custom Rule 9000001 Alert](evidence/screenshots/02-nmap-recon_03-detection-suricata-custom-rule.png)
*Suricata `eve.json` alert stream firing custom signature `9000001` (`CUSTOM Possible TCP Port Scan Detected - Home Lab`) during the full TCP SYN scan.*

### 3. Zeek `http.log` Native SQLi Tagging — DVWA SQLMap (Scenario 03)
![Zeek HTTP URI_SQLI Tagging](evidence/screenshots/03-webapp-attack_06-detection-zeek-http-sqli-tag.png)
*Zeek `http.log` automatically tagging SQLMap injection requests with `HTTP::URI_SQLI` in an attack where Suricata produced zero SQLi signatures.*

### 4. Zeek `dns.log` — Unusual Query Volume and Patterns (Scenario 07)
![Zeek DNS Tunneling Volume](evidence/screenshots/07-dns-tunneling_05-detection-zeek-dns-log-volume.png)
*Zeek `dns.log` showing unusual DNS query volume (`140` queries) and patterns, including rotation across `MX`, `TXT`, and `CNAME` record types and high-entropy `dnscat.*` subdomains.*

## Skills Demonstrated

- **SOC Alert Triage & Correlation:** Correlating SIEM alerts with `/var/log/auth.log`, `ss -tnp`, and Zeek protocol logs (`jq`/`grep`) while filtering out unrelated background noise (`sid:2022973`, `sid:2221036`).
- **Detection Engineering:** Writing and validating custom [Wazuh XML correlation rules](rules/wazuh-local-rules.xml) and [Suricata threshold signatures](rules/suricata-local.rules).
- **Network Forensics & Threat Hunting:** Identifying C2 duration/byte-ratio anomalies, DNS record-type rotation (`MX`/`TXT`/`CNAME`), and `SMB::FILE_OPEN` lateral movement traces.
- **Gap & Root-Cause Analysis:** Diagnosing silent `wazuh-syscheckd` stops, FIM blind spots on `/etc/crontab`, and signature-IDS evasion patterns.

## Documentation Navigation

- **Investigation Reports:** [`docs/scenarios/`](docs/scenarios/) — [01](docs/scenarios/01-ssh-bruteforce.md) · [02](docs/scenarios/02-nmap-recon.md) · [03](docs/scenarios/03-webapp-attack.md) · [04](docs/scenarios/04-privesc-persistence.md) · [05](docs/scenarios/05-lateral-movement-smb.md) · [06](docs/scenarios/06-c2-simulation.md) · [07](docs/scenarios/07-dns-tunneling.md)
- **MITRE ATT&CK Matrix:** [docs/mitre-attack-coverage.md](docs/mitre-attack-coverage.md)
- **Custom Rules:** [Wazuh (`100100`)](rules/wazuh-local-rules.xml) · [Suricata (`9000001`)](rules/suricata-local.rules)
- **Evidence Screenshots:** [`evidence/screenshots/`](evidence/screenshots/) (38 PNG files)

## Future Improvements

1. **Deploy `auditd` on Linux Targets:** Capture `execve` process execution and `/etc/crontab` modifications to close the Scenario 04 blind spot.
2. **Ingest Zeek Logs into Wazuh/OpenSearch:** Build automated correlation rules for DNS query spikes, `HTTP::URI_SQLI`, and long-duration/low-byte `conn.log` flows.
3. **Add a Windows + Sysmon Target:** Extend coverage to Active Directory, PowerShell, and Windows Event ID correlation.
4. **Validate Wazuh Active Response:** Test automated IP blocking on high-confidence alerts such as SSH brute force (`100100`).
5. **Version-Control Sensor Configs:** Export sanitized `ossec.conf`, `suricata.yaml`, and `local.zeek` configurations alongside the custom rules.

## Author

**Khalil Laknifli** · [GitHub](https://github.com/KvalixX) · [LinkedIn](https://www.linkedin.com/in/khalil-laknifli/)
