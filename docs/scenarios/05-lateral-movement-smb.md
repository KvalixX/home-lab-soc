# Scenario 05 — Lateral Movement via SMB

## Objective

Enumerate a Samba file share configured with weak lab credentials, upload a proof file from Kali Linux, and compare Zeek `smb_files.log` visibility against Suricata signature detection.

## Environment

| Role | Hostname / Label | IP Address | Relevant Services / Tools |
|---|---|---|---|
| Attacker | `kali` | `10.0.2.4` | `smbclient` |
| Target | `Ubuntu-Desktop` | `10.0.2.15` | Samba (`445/tcp`, share `shared`, user `smbuser`) |
| Monitoring | `Ubuntu-Server` | `10.0.2.3` | Zeek (`smb_files.log`), Suricata (`eve.json`) |

## Observed Activity

1. **Share enumeration:** `smbclient -L //10.0.2.15/ -U smbuser` enumerated available shares (`print$`, `shared`, `IPC$`).
2. **File upload:** Connected to `//10.0.2.15/shared` and uploaded `/etc/hostname` as `kali_access_proof.txt`, confirmed via `ls`.

```bash
# Kali — enumerate shares and upload proof file
smbclient -L //10.0.2.15/ -U smbuser
smbclient //10.0.2.15/shared -U smbuser
# smb: \> put /etc/hostname kali_access_proof.txt

# Ubuntu Server — Zeek SMB file log and Suricata check
sudo cat /opt/zeek/logs/current/smb_files.log 2>/dev/null | jq -c 'select(.id_orig_h=="10.0.2.4")'
sudo grep -a '"event_type":"alert"' /var/log/suricata/eve.json | grep "445"
```

## Available Telemetry

- **Zeek (`/opt/zeek/logs/current/smb_files.log`):** Recorded `SMB::FILE_OPEN` events from `10.0.2.4:38412` to `10.0.2.15:445` with `"path":"\\\\10.0.2.15\\shared"` and `"name":"kali_access_proof.txt"`, including `times_modified`, `times_accessed`, and `times_created` timestamps.
- **Suricata (`/var/log/suricata/eve.json`):** `grep "445"` returned zero alerts.

## Confirmed Detections

- **None (automated alerting):** Neither Suricata nor Zeek generated an automated alert; visibility came from forensic inspection of Zeek `smb_files.log` telemetry.

## Investigation Findings

Because the SMB session used valid credentials without exploiting a protocol vulnerability, signature-based IDS (Suricata) remained silent. Zeek's protocol parser (`smb_files.log`) provided complete forensic visibility into the accessed share (`\\10.0.2.15\shared`) and uploaded filename (`kali_access_proof.txt`).

## Detection Gaps

- **Confirmed Suricata Gap:** Zero alerts on port `445`; Emerging Threats (ET) SMB signatures target known protocol exploits (e.g., EternalBlue) rather than authenticated file transfers.
- Zeek `smb_files.log` provides telemetry rather than an automated alert; detecting anomalous lateral movement requires behavioral baselines (e.g., unexpected source host `10.0.2.4` accessing `445/tcp`).
- SMBv3 encryption, if enforced, would prevent filename/path inspection at the network layer.

## Background Noise

- None observed in the `smb_files.log` or Suricata `445` queries for this scenario.

## MITRE ATT&CK Mapping

- [T1021.002 — Remote Services: SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/) (Observed: authenticated `smbclient` upload; Supporting Telemetry: Zeek `smb_files.log`; Gap: Suricata).

## Evidence References

1. [SMB share enumeration](../../evidence/screenshots/05-lateral-movement-smb_01-attack-kali-smbclient-list.png) — Discovers `shared` on `10.0.2.15`.
2. [SMB file upload](../../evidence/screenshots/05-lateral-movement-smb_02-attack-kali-smbclient-upload.png) — Uploads `kali_access_proof.txt`.
3. [Zeek `smb_files.log`](../../evidence/screenshots/05-lateral-movement-smb_03-detection-zeek-smb-files-log.png) — Captures `SMB::FILE_OPEN` with path and filename.
4. [Suricata SMB gap](../../evidence/screenshots/05-lateral-movement-smb_04-suricata-no-smb-signature-gap.png) — Zero alerts matching port `445`.

## Lessons Learned

- Authenticated lateral movement using valid credentials evades exploit-focused IDS signatures and requires protocol metadata logging (Zeek) paired with host/share access baselines.
