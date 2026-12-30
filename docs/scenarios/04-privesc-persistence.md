# Scenario 04 — Privilege Escalation and Cron Persistence

## Objective

Exploit an intentional `sudo` misconfiguration (`NOPASSWD` on `/usr/bin/find`), establish persistence by appending a job to `/etc/crontab`, and evaluate whether Wazuh detects both the privilege escalation and the system file modification.

## Environment

| Role | Hostname / Label | IP Address | Relevant Services / Tools |
|---|---|---|---|
| Target / Local Attacker | `Ubuntu-Desktop` (`UbuntuUser`, agent `001`) | `10.0.2.15` | `linpeas`, `/usr/bin/find`, `/etc/crontab`, Wazuh Agent (`syscheck`) |
| Monitoring | `Ubuntu-Server` | `10.0.2.3` | Wazuh Manager & Dashboard |

## Observed Activity

1. **Privilege escalation discovery:** `linpeas` flagged that user `testuser` could run `(ALL) NOPASSWD: /usr/bin/find` on `Ubuntu-Desktop`, mapping it to `T1548.003`.
2. **Root shell escalation:** Executed `sudo find . -exec /bin/sh \; -quit`, yielding an interactive `root` shell (`whoami` → `root`).
3. **Persistence installation:** Appended `* * * * * root echo "persistence test $(date)" >> /tmp/persistence_proof.txt` to `/etc/crontab`.

```bash
# Ubuntu Desktop — GTFOBins sudo find escalation
sudo find . -exec /bin/sh \; -quit

# Verification of persistence entry in /etc/crontab
tail -3 /etc/crontab
```

## Available Telemetry

- **Wazuh Agent (`auth.log` / `journald` → Manager):** Recorded the `sudo` execution event at `Dec 28, 2026 @ 19:54:59.3...`.
- **Wazuh FIM (`syscheck`):** Zero alerts generated for `/etc/crontab` modification when querying `crontab` in Wazuh Threat Hunting (`Last 30 minutes`), even though `/etc` was within the configured `syscheck` scope and the service had been restarted.

## Confirmed Detections

- **Wazuh Rule `5402`:** Triggered `Successful sudo to ROOT executed.` (level `3`, informational).

## Investigation Findings

While Wazuh captured the initial `sudo` elevation event at low severity (rule `5402`), it missed the subsequent persistence modification to `/etc/crontab` entirely. In a real incident, low-severity `sudo` logs alone are insufficient to detect post-exploitation persistence without `auditd` process execution logging and verified realtime FIM on critical `/etc` files.

## Detection Gaps

- **Confirmed FIM Gap:** Wazuh `syscheck` generated zero alerts on `/etc/crontab` modification despite `/etc` being in scope.
- `wazuh-syscheckd` can silently stop after VM reboots if not explicitly checked (`wazuh-control status`).
- Without `auditd` (`execve` syscall auditing), the shell spawned by `find -exec /bin/sh` is indistinguishable from any legitimate `sudo` command in standard syslog.
- Local-only activity; network sensors (Suricata and Zeek) are not applicable.

## Background Noise

- None observed in the Wazuh Threat Hunting query (`crontab`) for this scenario.

## MITRE ATT&CK Mapping

- [T1548.003 — Abuse Elevation Control Mechanism: Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/) (Observed: `sudo find` root shell; Confirmed Detection: Wazuh rule `5402`, level `3`).
- [T1053.003 — Scheduled Task/Job: Cron](https://attack.mitre.org/techniques/T1053/003/) (Observed: `/etc/crontab` persistence entry; Detection: None — confirmed FIM gap).

## Evidence References

1. [linpeas `sudo` finding](../../evidence/screenshots/04-privesc-persistence_01-attack-linpeas-finding.png) — Identifies `NOPASSWD: /usr/bin/find` (`T1548.003`).
2. [Root shell via `sudo find`](../../evidence/screenshots/04-privesc-persistence_02-attack-find-privesc-root.png) — `whoami` returns `root`.
3. [Crontab persistence entry](../../evidence/screenshots/04-privesc-persistence_03-attack-crontab-persistence.png) — Appended test line in `/etc/crontab`.
4. [Wazuh FIM detection gap](../../evidence/screenshots/04-privesc-persistence_04-detection-gap-no-fim-crontab.png) — Search for `crontab` returns only rule `5402` (`Successful sudo to ROOT executed.`).

## Lessons Learned

- Always verify `wazuh-syscheckd` daemon health after VM reboots rather than assuming FIM coverage is active.
- Deploy `auditd` rules monitoring `execve` and writes to `/etc/crontab`, `/etc/cron.*`, and `/var/spool/cron` to close local persistence blind spots.
