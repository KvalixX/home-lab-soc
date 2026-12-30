# Scenario 02 — Network Reconnaissance (Nmap SYN Scan)

## Objective

Perform a full TCP SYN port scan against the Ubuntu Desktop target from Kali Linux, validate custom Suricata rule `9000001`, and correlate the IDS alert with Zeek `conn.log` connection metadata.

## Environment

| Role | Hostname / Label | IP Address | Relevant Services / Tools |
|---|---|---|---|
| Attacker | `kali` | `10.0.2.4` | Nmap 7.99 |
| Target | `Ubuntu-Desktop` | `10.0.2.15` | OpenSSH (`22/tcp`) |
| Monitoring | `Ubuntu-Server` | `10.0.2.3` | Suricata (`enp0s3`), Zeek (`conn.log`) |

## Observed Activity

1. **Baseline check:** Suricata `eve.json` alert stream was empty and Zeek `conn.log` showed only routine background HTTP/DNS traffic.
2. **Full TCP SYN scan:** Kali executed `nmap -sS -p- -T4 10.0.2.15`, scanning all 65,535 TCP ports in `54.48` seconds and identifying `22/tcp open ssh` (`65534 closed tcp ports (reset)`).

```bash
# Kali — full TCP SYN scan
nmap -sS -p- -T4 10.0.2.15

# Ubuntu Server — live sensor inspection and Zeek query
sudo tail -f /var/log/suricata/eve.json | grep --line-buffered '"event_type":"alert"'
sudo cat /opt/zeek/logs/current/conn.log | jq -c 'select(.id_orig_h=="10.0.2.4" and .id_resp_h=="10.0.2.15") | {src: .id_orig_h, dst: .id_resp_h, port: .id_resp_p, proto, conn_state, history}' | head -20
```

## Available Telemetry

- **Suricata (`/var/log/suricata/eve.json`):** Recorded multiple alerts for `signature_id: 9000001` (`CUSTOM Possible TCP Port Scan Detected - Home Lab`, severity `2`, `category: Attempted Information Leak`) from `10.0.2.4` to `10.0.2.15`.
- **Zeek (`/opt/zeek/logs/current/conn.log`):** Recorded short-lived TCP connections from `10.0.2.4` to `10.0.2.15` with `conn_state: "REJ"` and `history: "Sr"` on closed ports (e.g., `587`, `5900`, `111`, `53`, `3306`, `443`, `80`), and `conn_state: "RSTO"` / `history: "ShR"` on open port `22`.

## Confirmed Detections

- Custom Suricata rule `9000001` (`flags:S; threshold: type both, track by_src, count 20, seconds 10;`) fired repeatedly during the SYN scan.

## Investigation Findings

Suricata provided immediate signature-based alerting via custom threshold rule `9000001`, while Zeek `conn.log` telemetry independently confirmed the scan behavior (`Sr` / `REJ` on closed ports vs `ShR` / `RSTO` on open port `22/tcp`). Combining IDS alerts with `conn.log` state metadata allowed rapid triage without inspecting raw PCAPs.

## Detection Gaps

- A static threshold (`20` SYN packets in `10` seconds) can miss slow scans (`-T1`/`-T2`) or trigger on legitimate vulnerability scanners.
- Zeek `conn.log` provides connection telemetry rather than a standalone alert unless correlated in a SIEM or Zeek notice script.
- Passive visibility depends on VirtualBox network placement; unicast traffic not reaching `enp0s3` on `Ubuntu-Server` would not be inspected.

## Background Noise

- Suricata `eve.json` also logged `signature_id: 2022973` (`ET INFO Possible Kali Linux hostname in DHCP Request Packet`, severity `1`) from `10.0.2.4:68` to `10.0.2.2:67` during the capture window.

## MITRE ATT&CK Mapping

- [T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/) (Observed: `nmap -sS -p- -T4`; Confirmed Detection: Suricata SID `9000001`; Supporting Telemetry: Zeek `conn.log`).

## Evidence References

1. [Baseline Suricata and Zeek](../../evidence/screenshots/02-nmap-recon_01-baseline-suricata-zeek.png) — Clean `eve.json` alert stream and routine `conn.log` entries.
2. [Nmap SYN scan on Kali](../../evidence/screenshots/02-nmap-recon_02-attack-kali-synscan.png) — Scan output (`54.48 seconds`, `22/tcp open ssh`).
3. [Suricata custom rule alert](../../evidence/screenshots/02-nmap-recon_03-detection-suricata-custom-rule.png) — Multiple `sid:9000001` alerts in `eve.json`.
4. [Zeek `conn.log` scan pattern](../../evidence/screenshots/02-nmap-recon_04-detection-zeek-connlog.png) — `REJ`/`Sr` entries across probed ports.

## Lessons Learned

- Combining Suricata threshold alerting with Zeek connection state metadata (`conn_state`, `history`) accelerates triage by immediately showing both the scan trigger and which ports responded.
