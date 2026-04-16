# LogAnalyzerSOC

Modular SOC-style log processing and security analytics pipeline for real-time threat detection, correlation, and incident generation.

The system implements a fully stage-based architecture covering ingestion, parsing, normalization, enrichment, detection, correlation, and incident synthesis with MITRE ATT&CK mapping.

---

## Status

![Python](https://img.shields.io/badge/python-3.11+-blue.svg)
![Architecture](https://img.shields.io/badge/architecture-event--pipeline-lightgrey.svg)
![SOC Pipeline](https://img.shields.io/badge/security-SOC%20pipeline-red.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

---

## System Overview

The platform implements a deterministic, event-driven pipeline for processing and analyzing security telemetry.

### Core Processing Flow

```

Ingestion → Parsing → Normalization → Enrichment → Windowing → Detection → Suppression → Correlation → Incident Builder → Reporting

```

Each stage operates as an isolated processing unit, enabling composability and maintainability across the pipeline.

---

## Architecture Principles

- Strict separation of processing stages
- Rule-driven detection logic (YAML-based configuration)
- ECS-aligned event normalization model
- Stateless processing where applicable
- Backpressure-aware event handling
- Deduplication at alert and incident layers
- Deterministic and reproducible outputs
- Enrichment-first processing pipeline design

---

## Repository Structure

```

LogAnalyzerSOC/
│
├── collectors/              # Data ingestion layer
│   ├── ssh_collector.py
│   ├── fluentbit_collector.py
│   └── file_collector.py
│
├── parsers/                 # Log format parsers
│   └── nginx_parser.py
│
├── normalization/           # ECS transformation layer
│   └── ecs_mapper.py
│
├── enrichment/              # Context enrichment modules
│   ├── geoip.py
│   └── risk_engine.py
│
├── windowing/               # Time-window aggregation engine
│   └── sliding_window.py
│
├── detection/               # Rule-based detection engine
│   ├── rules/
│   └── engine.py
│
├── correlation/             # Multi-event attack correlation
│   └── correlator.py
│
├── incidents/               # Incident construction engine
│   └── builder.py
│
├── storage/                 # Persistence layer (SQLite)
│   └── sqlite_repo.py
│
├── reporting/               # Structured output generation
│
├── config/                  # System configuration and rules
│
├── tests/                   # Validation datasets and scenarios
│
├── main.py                  # Pipeline entry point
└── docker-compose.yml       # Deployment configuration

````

---

## Ingestion Layer

The ingestion layer supports multiple telemetry sources:

- SSH-based log streaming (remote tail ingestion)
- Fluent Bit TCP JSON ingestion
- File-based replay ingestion for historical analysis

### Unified Event Schema

```json
{
  "raw_log": "...",
  "meta": {
    "source": "nginx",
    "host": "server-1",
    "timestamp": "auto"
  }
}
````

---

## Detection Engine

A configurable rule-based detection system powered by YAML definitions.

### Supported Detection Types

* Brute force authentication attempts
* Reconnaissance and scanning activity
* Authentication anomalies
* HTTP enumeration patterns
* High-frequency error bursts (401 / 403 / 404)

The engine prioritizes deterministic detection logic to ensure auditability and reproducibility.

---

## Correlation Engine

The correlation layer reconstructs multi-stage attack behaviors across time windows.

### Example Attack Chains

* Recon → Credential stuffing → Successful authentication
* Recon → Web enumeration → Exploitation attempts
* Distributed low-intensity brute force aggregation

Output is structured as attack chains linked to entities, time windows, and event relationships.

---

## MITRE ATT&CK Mapping

Each incident is enriched with MITRE ATT&CK classification.

### Examples

* T1110 — Brute Force
* T1595 — Active Scanning
* T1190 — Exploit Public-Facing Application

### Enrichment Includes

* Technique mapping
* Tactic classification
* Attack phase labeling
* Response recommendations

---

## Risk Scoring Engine

Each event is assigned a deterministic risk score (0–100) based on behavioral and contextual factors:

* Authentication failure frequency
* Request pattern entropy
* Internal vs external origin analysis
* HTTP response distribution
* GeoIP uncertainty metrics

---

## Windowing Strategy

* Sliding window size: 5 minutes
* Step interval: 1 minute

This model ensures continuous detection coverage and temporal consistency in event aggregation.

---

## Storage Layer

The system uses a lightweight persistence layer based on SQLite with:

* Event deduplication via fingerprinting
* Idempotent insert handling
* Replay-safe ingestion model
* Historical reconstruction support

---

## Incident Model

Each generated incident includes:

* Severity classification (low / medium / high / critical)
* Correlated event chain
* Affected entities (IPs, hosts, users)
* Full timeline reconstruction
* Triggering detection rules
* MITRE ATT&CK mapping
* Response recommendations

---

## Technology Stack

* Python 3.11+
* YAML-based rule engine
* SQLite persistence layer
* Paramiko for SSH ingestion
* GeoIP2 for enrichment
* Standard library–first implementation approach

---

## Deployment

### Docker

```bash
docker-compose up --build
```

Supports containerized execution of the full pipeline.

---

## CI Strategy

Planned continuous integration includes:

* Static code analysis (ruff / flake8)
* Unit testing (pytest)
* Rule validation tests
* Replay-based ingestion testing

---

## Current System Profile

| Component       | State              |
| --------------- | ------------------ |
| Ingestion       | Stable             |
| Parsing         | Robust             |
| Normalization   | Production-ready   |
| Detection       | Stable rule engine |
| Correlation     | Operational        |
| Incident Engine | Mature pipeline    |
| Enrichment      | Active             |

---

## Testing

Validation datasets:

```
tests/sample_logs/
```

Execution:

```bash
python main.py
```

Supports deterministic replay-based validation of pipeline behavior.

---

## System Design

The architecture is designed as a SOC-grade telemetry processing system with emphasis on:

* Explainable detection logic
* Deterministic processing pipeline
* Reproducible security outcomes
* Modular stage isolation
* Extensibility toward SIEM-class systems

---

## System Evolution

The architecture is structured for extension into:

* Distributed SIEM pipeline
* Real-time detection infrastructure
* Threat intelligence fusion layer
* Multi-node correlation system
* Advanced analytics and enrichment modules

