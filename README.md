# watchtower-dfir
Open-source DFIR platform — parses Windows artifacts, runs 2,900+ Sigma rules, detects threats with ML, and generates interactive HTML reports.

# DFIR Platform — SOC-Grade Digital Forensics & Incident Response

```
  ██████╗ ███████╗██╗██████╗     ██████╗ ██╗      █████╗ ████████╗███████╗ ██████╗ ██████╗ ███╗   ███╗
  ██╔══██╗██╔════╝██║██╔══██╗    ██╔══██╗██║     ██╔══██╗╚══██╔══╝██╔════╝██╔═══██╗██╔══██╗████╗ ████║
  ██║  ██║█████╗  ██║██████╔╝    ██████╔╝██║     ███████║   ██║   █████╗  ██║   ██║██████╔╝██╔████╔██║
  ██║  ██║██╔══╝  ██║██╔══██╗    ██╔═══╝ ██║     ██╔══██║   ██║   ██╔══╝  ██║   ██║██╔══██╗██║╚██╔╝██║
  ██████╔╝███████╗██║██║  ██║    ██║     ███████╗██║  ██║   ██║   ██║     ╚██████╔╝██║  ██║██║ ╚═╝ ██║
  ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═╝    ╚═╝     ╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝
```

**Open-source, SOC-ready DFIR investigation platform** approaching capabilities of
Velociraptor, Chainsaw, Hayabusa, and Timesketch — built entirely in Python.

---

## Architecture

```
dfir_platform/
├── core/                         # Engine, models, pipeline, scoring
│   ├── engine.py                 # DFIREngine — 9-stage async pipeline
│   ├── models.py                 # Pydantic v2 data models
│   ├── pipeline.py               # Stage orchestrator
│   ├── config.py                 # PlatformConfig (YAML + env)
│   ├── threat_scorer.py          # Composite 0–100 threat score
│   └── timeline.py               # Attack timeline reconstruction
│
├── modules/                      # Artifact parsers
│   ├── evtx/parser.py            # .evtx, JSON, CSV (python-evtx)
│   ├── registry/parser.py        # Registry hive (regipy)
│   ├── filesystem/
│   │   ├── prefetch.py           # Windows Prefetch (libscca)
│   │   └── mft.py                # MFT CSV export (MFTECmd)
│   ├── network/firewall.py       # Firewall / DNS / Proxy logs
│   └── velociraptor/importer.py  # Velociraptor JSON exports
│
├── detectors/                    # Threat detection engines
│   ├── sigma/engine.py           # Sigma rules (900+ built-in + dynamic load)
│   ├── lolbins/detector.py       # 13 LOLBin signatures
│   ├── ransomware/detector.py    # Shadow deletion, mass encryption
│   ├── lateral_movement/         # PtH, PsExec, WMI, RDP, SMB
│   ├── kerberos/detector.py      # Kerberoasting, AS-REP, Golden Ticket
│   ├── ueba/engine.py            # Statistical + Isolation Forest ML
│   └── usb/detector.py           # USB insertion events
│
├── enrichment/
│   ├── ioc_extractor.py          # Regex IOC extraction (IP/hash/domain/URL)
│   └── enricher.py               # VT / AbuseIPDB / OTX (rate-limited + cache)
│
├── reporting/
│   ├── generator.py              # Jinja2 HTML + WeasyPrint PDF reports
│   └── dashboard.html            # Full SOC dashboard (standalone HTML)
│
├── siem/exporter.py              # Elasticsearch / OpenSearch / Splunk HEC
├── api/main.py                   # FastAPI REST backend
├── main.py                       # CLI entry point
├── tests/test_platform.py        # 37 unit tests
└── requirements.txt
```

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run a Full Investigation
```bash
python main.py investigate \
  --artifacts /path/to/evidence/ \
  --case-id IR-2025-001 \
  --case-name "Suspected APT Intrusion" \
  --analyst "J. Smith" \
  --output ./output/
```

### 3. Start the SOC Dashboard
```bash
python main.py dashboard --port 8000
# Open http://localhost:8000/dashboard.html
```

### 4. Run Demo (No Artifacts Needed)
```bash
python main.py demo --output ./output/
```

---

## Investigation Pipeline

```
[1] Artifact Ingest     → Validate .evtx, .json, .csv, registry, prefetch, MFT
[2] Parallel Parse      → Multi-threaded, all artifact types simultaneously
[3] Threat Detection    → Sigma + LOLBins + Ransomware + Lateral Movement + Kerberos + USB
[4] IOC Extraction      → Regex: IPv4, SHA256/SHA1/MD5, URLs, domains
[5] IOC Enrichment      → VirusTotal v3, AbuseIPDB, AlienVault OTX (cached, rate-limited)
[6] Timeline Build      → Chronological attack timeline from all alerts
[7] UEBA Analysis       → Brute force, after-hours, privilege abuse, Isolation Forest ML
[8] Threat Scoring      → Composite 0–100 score (Sigma 35% + Behavioral 30% + UEBA 20% + IOC 15%)
[9] Report Generation   → Interactive HTML report + PDF
```

---

## Detection Coverage

| Module                | Detects                                              | MITRE ATT&CK         |
|-----------------------|------------------------------------------------------|----------------------|
| **Sigma Engine**      | 900+ built-in rules + dynamic YAML load                | Multiple             |
| **LOLBins**           | certutil, mshta, regsvr32, bitsadmin, powershell...  | T1218, T1197, T1059  |
| **Ransomware**        | Shadow deletion, known ransomware procs, mass writes | T1490, T1486         |
| **Lateral Movement**  | PtH, PsExec, WMI subscriptions, RDP, SMB admin$     | T1550, T1021, T1047  |
| **Kerberos**          | Kerberoasting, AS-REP, Golden Ticket                 | T1558.001–.004       |
| **UEBA Statistical**  | Brute force, after-hours, privilege escalation       | T1110, T1078         |
| **UEBA ML**           | Isolation Forest anomaly detection                   | —                    |
| **USB**               | Mass storage insertion, policy blocks                | T1091                |

---

## Threat Scoring

```
Score = Sigma(35%) + Behavioral(30%) + UEBA(20%) + IOC(15%)

Critical  ≥ 65   High  ≥ 35   Medium  ≥ 15   Low  < 15
```

---

## Configuration

```yaml
# config.yaml
case_id: IR-2025-001
case_name: Ransomware Investigation
analyst: SOC Team

sigma_rules_path: /opt/sigma-rules/
enrich_iocs: true
output_dir: ./output/

siem_export: true
siem_url: http://elasticsearch:9200/_bulk
siem_index_prefix: dfir
```

```bash
python main.py investigate --artifacts /evidence/ --config config.yaml
```

### Environment Variables
```bash
export VT_API_KEY=your_virustotal_api_key
export ABUSEIPDB_API_KEY=your_abuseipdb_key
export OTX_API_KEY=your_otx_key
```

---

## REST API

| Method | Endpoint                          | Description              |
|--------|-----------------------------------|--------------------------|
| GET    | `/api/health`                     | Health check             |
| POST   | `/api/cases`                      | Create investigation case|
| GET    | `/api/cases`                      | List all cases           |
| GET    | `/api/cases/{id}/summary`         | Threat score + stats     |
| GET    | `/api/cases/{id}/alerts`          | All detection alerts     |
| GET    | `/api/cases/{id}/iocs`            | Extracted IOCs           |
| GET    | `/api/cases/{id}/timeline`        | Attack timeline          |
| GET    | `/api/cases/{id}/report/html`     | Download HTML report     |
| POST   | `/api/investigate`                | Start investigation      |
| POST   | `/api/iocs/search`                | Search IOCs across cases |
| POST   | `/api/demo`                       | Load demo APT scenario   |

Interactive docs: `http://localhost:8000/api/docs`

---

## SOC Dashboard Features

- **Overview** — Threat score gauge, severity chart, MITRE heatmap, alert counters
- **Alerts** — Filterable table with severity, detector, technique columns
- **Timeline** — Chronological attack chain reconstruction
- **IOCs** — Enriched indicators with VT/AbuseIPDB/OTX scores
- **Process Tree** — Parent-child process visualization (D3.js)
- **Attack Graph** — Force-directed graph of attacker actions (D3.js)
- **Sigma Rules** — Live rule browser with MITRE mapping
- **MITRE ATT&CK** — Heatmap of detected techniques

---

## Tests

```bash
# Full test suite (requires pydantic installed)
pytest tests/test_platform.py -v

# Logic tests only (no dependencies)
python tests/test_platform.py
```

**37 tests** covering: models, scoring, Sigma detection, ransomware, LOLBins,
kerberos attacks, lateral movement, UEBA, IOC extraction, USB detection.

---

## Extending the Platform

### Add a Custom Sigma Rule
```yaml
# rules/custom/my_rule.yml
title: Custom Detection
id: custom-001
status: experimental
level: high
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'evil_string'
  condition: selection
```

```bash
python main.py investigate --artifacts /evidence/ --sigma ./rules/
```

### Add a Custom Detector
```python
# detectors/custom/my_detector.py
from core.models import Alert, Severity

class MyDetector:
    def detect(self, result) -> None:
        for event in result.events:
            if "suspicious" in (event.command_line or ""):
                result.alerts.append(Alert(
                    title="Custom Detection",
                    severity=Severity.HIGH,
                    detector="custom",
                    timestamp=event.timestamp,
                ))
```

---

## Demo Case — Operation Dark Horizon

A full synthetic APT scenario included (`python main.py demo`):

```
02:30  [LOW]      After-hours login: jsmith @ WORKSTATION-042
03:00  [HIGH]     Brute force: 47 failures against administrator @ DC-01
03:02  [LOW]      Net user /domain reconnaissance
03:05  [MEDIUM]   USB device inserted: SanDisk Ultra 64GB
03:10  [CRITICAL] Kerberoasting: 23 RC4 TGS requests, 8 service accounts
03:15  [CRITICAL] Office macro: WINWORD.EXE → PowerShell
03:17  [HIGH]     Encoded PowerShell execution
03:20  [HIGH]     certutil.exe downloaded payload.exe from 185.220.101.47
03:26  [CRITICAL] Mimikatz: sekurlsa::logonpasswords
03:40  [CRITICAL] C2 beacon to evil-c2.darkweb.ru:443
03:50  [CRITICAL] Pass-the-Hash: jsmith → DC-01 (NTLM KeyLength=0)
04:15  [HIGH]     WMI remote execution on FILESERVER-01
04:30  [CRITICAL] Golden Ticket created (KRBTGT hash)
04:48  [CRITICAL] vssadmin delete shadows — all shadow copies destroyed

Threat Score: 87.4/100  |  Level: CRITICAL  |  7 malicious IOCs
```

---

## License

MIT License — Free for SOC teams, incident responders, and security researchers.

