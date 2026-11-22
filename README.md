# ELK SOC Detection Lab

A SIEM/SOC detection lab built on the **Elastic Stack (ELK)**: Windows event collection with Winlogbeat and Sysmon, normalisation with Logstash, **33 custom detection rules** (ES|QL and KQL) mapped to **MITRE ATT&CK**, attack simulation from Kali Linux, and a **Python alerting script** that scores events to filter false positives before emailing the SOC analyst.

Built during a SOC internship (July – September 2026) as an end-of-year engineering project (PFA).

> *FR — Plateforme de supervision et de détection des menaces basée sur la stack ELK : collecte Windows (Winlogbeat, Sysmon), 33 règles de détection ES|QL/KQL mappées MITRE ATT&CK, simulation d'attaques depuis Kali Linux et alerting Python avec filtrage des faux positifs.*

---

## Architecture

```mermaid
flowchart TD
    A[Windows endpoint<br/>Security, Sysmon, PowerShell, OpenSSH logs] -->|Winlogbeat 9.5| B[Logstash<br/>TCP 5044 · field normalisation]
    B --> C[Elasticsearch 8.19<br/>index winlogbeat-*]
    C --> D[Kibana 8.19<br/>Discover · dashboards]
    D --> E[Detection rules<br/>33 ESQL / KQL rules]
    E --> F[Kibana alerts]
    C -->|_query API| G[Python alert monitor<br/>scoring · TP/FP filter]
    D -->|alerting API: fetch ESQL rules| G
    G -->|email| H[SOC analyst]
    K[Kali Linux<br/>attack simulation] -.->|nmap, brute force, ...| A
```

| Machine | Role |
|---|---|
| Ubuntu Server 24.04 | Elasticsearch 8.19.19, Logstash, Kibana 8.19.19 |
| Windows 10 | Monitored endpoint — Winlogbeat 9.5.0, Sysmon, PowerShell Script Block Logging, OpenSSH |
| Kali Linux | Attack simulation (Nmap scans, SSH/RDP brute force, PowerShell payloads) |

## Repository layout

```
config/
  winlogbeat.yml              # channels and event IDs collected on Windows
  logstash-winlogbeat.conf    # Beats input, ECS normalisation, Elasticsearch output
rules/
  esql/                       # 27 ES|QL detection rules
  kql/                        # 6 KQL / threshold rules
  rules_catalog.csv           # id, name, severity, risk score, MITRE technique
scripts/
  esql_email_alerts.py        # ES|QL execution, TP/FP scoring, email alerting
.env.example                  # configuration template (no secrets in code)
```

## Detection rules

| # | Rule | Severity | MITRE ATT&CK |
|---|---|---|---|
| 01 | [Suspicious File Download](rules/esql/01-suspicious-file-download.esql) | High | T1105 |
| 02 | [Windows Event Log Clearing](rules/esql/02-windows-event-log-clearing.esql) | High | T1070.001 |
| 03 | [Security Service Stop or Disable](rules/esql/03-security-service-stop-or-disable.esql) | Critical | T1562.001 |
| 04 | [SSH Single-account Brute Force](rules/esql/04-ssh-single-account-brute-force-windows.esql) | High | T1110.001 |
| 05 | [Successful RDP Login](rules/esql/05-successful-rdp-login.esql) | Medium | T1021.001 |
| 06 | [Suspicious Network Connection (PowerShell)](rules/esql/06-suspicious-network-connection-winlogbeat.esql) | Medium | T1105, T1059.001 |
| 07 | [Successful Login Outside Working Hours](rules/esql/07-connexion-reussie-hors-horaires-windows.esql) | Medium | — |
| 08 | [SSH Username Spraying](rules/esql/08-ssh-username-spraying.esql) | High | T1110.003 |
| 09 | [Process Executed from Temp or AppData](rules/esql/09-process-executed-from-temp-or-appdata-winlogbeat.esql) | Medium | T1204.002, T1036 |
| 10 | [PowerShell Download Activity](rules/esql/10-powershell-download-activity-winlogbeat.esql) | Medium | T1105 |
| 11 | [Windows Firewall Rule Modification](rules/kql/11-windows-firewall-rule-modification-winlogbeat.kql) | High | T1562.004 |
| 12 | [Multiple Network Connection Attempts](rules/esql/12-multiple-network-connection-attempts-windows.esql) | Medium | T1046 |
| 13 | [TCP Network Scan](rules/esql/13-tcp-network-scan-windows.esql) | Medium | T1046 |
| 14 | [Successful Login After Multiple Failures](rules/esql/14-successful-login-after-multiple-failures-windows.esql) | High | T1110 |
| 15 | [SSH Root Login Detected](rules/esql/15-ssh-root-login-detected.esql) | High | T1078 |
| 16 | [Failed Network Logon](rules/esql/16-failed-rdp-logon-winlogbeat.esql) | Medium | T1110 |
| 17 | [Account Disabled or Deleted](rules/kql/17-account-disabled-or-deleted-winlogbeat.kql) | High | T1531 |
| 18 | [Repeated Administrator Login Failures](rules/esql/18-repeated-administrator-login-failures.esql) | High | T1110 |
| 19 | [SSH Authorized Key Addition](rules/esql/19-ssh-authorized-key-addition.esql) | Critical | T1098.004 |
| 20 | [PowerShell History Clearing](rules/esql/20-powershell-history-clearing.esql) | High | T1070.003 |
| 21 | [Suspicious PowerShell Parent Process](rules/esql/21-suspicious-powershell-invocation-based-on-parent-process-winlogbeat.esql) | High | T1059.001 |
| 22 | [Administrator Shell Execution](rules/esql/22-administrator-shell-execution.esql) | High | T1059 |
| 23 | [Multiple Failed Logons (threshold)](rules/kql/23-multiple-failed-logons-winlogbeat.kql) | High | T1110 |
| 24 | [Windows Audit Policy Modification](rules/esql/24-windows-audit-policy-modification.esql) | High | T1562.002 |
| 25 | [Windows Password Change Detected](rules/esql/25-windows-password-change-detected.esql) | Medium | — |
| 26 | [Windows Scheduled Task Creation](rules/esql/26-windows-scheduled-task-creation.esql) | High | T1053.005 |
| 27 | [SSH Login Attempt – Nonexistent Account](rules/esql/27-ssh-login-attempt-nonexistent-account.esql) | Medium | T1110 |
| 28 | [Suspicious PowerShell Arguments](rules/esql/28-suspicious-powershell-arguments-winlogbeat.esql) | Medium | T1059.001 |
| 29 | [Suspicious Reverse Shell Command](rules/esql/29-suspicious-reverse-shell-command.esql) | Critical | T1059 |
| 30 | [Windows Service Creation](rules/kql/30-windows-service-creation-winlogbeat.kql) | Medium | T1543.003 |
| 31 | [User Added to Administrators Group](rules/esql/31-user-added-to-administrators-group-winlogbeat.esql) | Critical | T1098.007 |
| 32 | [Windows Process Creation (LOLBins)](rules/kql/32-windows-process-creation-winlogbeat.kql) | Medium | T1059 |
| 33 | [Windows Account Creation](rules/kql/33-windows-account-creation-winlogbeat.kql) | Medium | T1136.001 |

Coverage spans the attack chain: reconnaissance (T1046), credential access (T1110.x), initial access / lateral movement (T1021.001, T1078), execution (T1059.x, T1204.002), persistence (T1053.005, T1098.x, T1136.001, T1543.003), privilege escalation, and defense evasion (T1070.x, T1562.x).

### Data sources the rules depend on

- **Process creation auditing with command line** (Security 4688)
- **PowerShell Script Block Logging** (4104)
- **Sysmon** (event 1 process creation, event 3 network connection)
- **OpenSSH/Operational** channel

## Python alert monitor

[`scripts/esql_email_alerts.py`](scripts/esql_email_alerts.py):

1. Fetches enabled ES|QL rules from the **Kibana alerting API** (no rules hard-coded).
2. Runs each query through the **Elasticsearch `_query` API**.
3. Deduplicates events with a **SHA-256 hash** of each row, persisted in `alert_state.json`.
4. Scores each new event (rule context, encoded/hidden PowerShell, download tools, Temp/AppData paths, suspicious parent → child, reverse-shell patterns, suspicious ports…).
5. Emails only events whose score reaches `TP_THRESHOLD` (default 50), with the reasons behind the score.

```powershell
pip install -r requirements.txt
copy .env.example .env   # then edit .env
python scripts\esql_email_alerts.py
```

## Validation

Each rule was validated end-to-end: controlled attack from Kali or on the endpoint → event collected by Winlogbeat → Logstash → Elasticsearch → rule fires in Kibana → alert scored and emailed by the Python monitor. Example: an `nmap -sT` scan from Kali triggered **TCP Network Scan – Windows** and **Multiple Network Connection Attempts – Windows**.

## Known limitations and next steps

- Lab only: Winlogbeat → Logstash traffic is **not TLS-encrypted** (first item before production).
- Single monitored endpoint; thresholds were tuned on lab traffic and need re-calibration on real traffic.
- Rules 05 and 16 have no time window; rule 16 matches network logons (type 3), not RDP-specific logons (type 10).
- The TP/FP score is heuristic. Next step: ML-based classification to further reduce false positives.
- Planned: Linux and network-device sources, correlation rules, automated response actions.

## Author

**Hiba El Hjouji** — Cybersecurity engineering student, FST Guéliz (Université Cadi Ayyad).
[LinkedIn](https://linkedin.com/in/hiba-elhjouji)
