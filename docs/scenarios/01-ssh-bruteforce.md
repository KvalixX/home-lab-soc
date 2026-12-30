# Scenario 01 — SSH Brute Force

## Objective

Generate controlled SSH authentication failures from Kali Linux against the Ubuntu Desktop target, validate custom Wazuh correlation rule `100100`, and correlate the resulting SIEM alert with host authentication logs (`/var/log/auth.log`).

## Environment

| Role | Hostname / Label | IP Address | Relevant Services / Tools |
|---|---|---|---|
| Attacker | `kali` | `10.0.2.4` | Hydra v9.7 |
| Target | `Ubuntu-Desktop` (`UbuntuUser`, agent `001`) | `10.0.2.15` | OpenSSH (`sshd`), Wazuh Agent |
| Monitoring | `Ubuntu-Server` | `10.0.2.3` | Wazuh Manager & Dashboard |

## Observed Activity

1. **Baseline check:** Wazuh Threat Hunting view confirmed zero matching alerts in the last 5 minutes prior to execution.
2. **Brute force execution:** Hydra was launched from Kali against `ssh://10.0.2.15` targeting lab account `testuser` with `/usr/share/wordlists/rockyou.txt` (`-t 4 -f`).
3. **Credential discovery:** Hydra identified the valid lab test password (`<lab_test_password>`) for `testuser` and terminated (`1 of 1 target successfully completed`).

```bash
# Kali — controlled SSH password guessing against lab target
hydra -l testuser -P /usr/share/wordlists/rockyou.txt ssh://10.0.2.15 -t 4 -f

# Ubuntu Desktop — host authentication log and firewall state verification
sudo tail -n 50 /var/log/auth.log
sudo iptables -L -n
```

## Available Telemetry

- **Wazuh Agent (`journald` → Manager):** Collected `sshd-session` failed password events (`Failed password for testuser from 10.0.2.4 port <src_port> ssh2`).
- **Host `/var/log/auth.log`:** Recorded `pam_unix(sshd:auth): authentication failure` and `Failed password for testuser from 10.0.2.4` entries, followed by the successful login (`session opened for user testuser(uid=1002)`).
- **Host `iptables`:** Inspected via `sudo iptables -L -n`, showing default `ACCEPT` policies with empty `INPUT`, `FORWARD`, and `OUTPUT` chains.

## Confirmed Detections

- Custom Wazuh rule `100100` (`rules/wazuh-local-rules.xml`) triggered a **level 10** alert (`SSH Brute Force detected in home lab - 5+ failed logins in 60s from same source`), mapped to MITRE ATT&CK `T1110`.
- Alert details confirmed `rule.frequency: 5`, `data.srcip: 10.0.2.4`, `data.dstuser: testuser`, and `previous_output` listing 4 prior `sshd-session` failures (`5160`, `5156`, `5153`, `5150`) preceding `5167` at `Dec 26 20:30:07`.

## Investigation Findings

Host-based log collection via the Wazuh agent reliably captured SSH authentication failures and correlated them using stateful frequency rule `100100` (`if_matched_sid: 5760`, `frequency: 5`, `timeframe: 60`, `same_source_ip`). Cross-referencing `/var/log/auth.log` confirmed the exact source IP (`10.0.2.4`), target account (`testuser`), and timestamps. The `iptables -L -n` output confirmed that detection was strictly passive, with no host-based firewall blocking active.

## Detection Gaps

- Fixed threshold (`5` failures in `60` seconds) can be bypassed by low-and-slow password spraying or brute force below the rate limit.
- No Suricata or Zeek network-layer SSH telemetry or alerting was captured or demonstrated in this scenario's evidence set.
- No automated prevention (Wazuh Active Response or `iptables` drop rule) was configured.

## Background Noise

- None observed in the Wazuh Threat Hunting baseline or alert details for this scenario.

## MITRE ATT&CK Mapping

- [T1110.001 — Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Observed: Hydra dictionary attack; Confirmed Detection: Wazuh rule `100100` tagged `T1110`).

## Evidence References

1. [Baseline Wazuh state](../../evidence/screenshots/01-ssh-bruteforce_01-baseline-wazuh.png) — Clean Threat Hunting view prior to the test.
2. [Hydra execution on Kali](../../evidence/screenshots/01-ssh-bruteforce_02-attack-kali-hydra.png) — Brute force run against `testuser` on `10.0.2.15`.
3. [Wazuh alert details](../../evidence/screenshots/01-ssh-bruteforce_03-detection-wazuh-alert.png) — Rule `100100` (level 10) correlation with `previous_output`.
4. [Host `/var/log/auth.log` correlation](../../evidence/screenshots/01-ssh-bruteforce_04-correlation-authlog.png) — Matching `sshd-session` failure timestamps and PIDs.
5. [Host `iptables` baseline check](../../evidence/screenshots/01-ssh-bruteforce_05-bonus-iptables.png) — Confirms empty `INPUT`/`FORWARD`/`OUTPUT` chains (no active firewall block).

## Lessons Learned

- Correlating `journald` / `auth.log` events with a stateful frequency rule (`100100`) provides immediate alerting for fast SSH brute force.
- Verifying firewall state (`iptables -L -n`) is essential to distinguish between passive detection and active prevention.
