# ThreatLens

### Intelligent Threat Detection, Correlation and Investigation Platform

**Detect. Correlate. Investigate.**

ThreatLens is a mini-SIEM cybersecurity platform designed to detect suspicious activities, correlate security alerts, enrich indicators using threat intelligence, and support security analysts during incident investigation.

IIt combines rule-based detection, MITRE ATT&CK mapping, threat intelligence matching, risk assessment, attack chain correlation, and case management through an interactive security dashboard.

## Dashboard Preview

![ThreatLens Dashboard](threatlens-dashboard.png)

---

## Features

### 1. Security Event Ingestion
- Ingest and process security events.
- Normalize incoming event data.
- Generate security alerts from detected activities.

### 2. Sigma Rule Detection
- YAML-based Sigma detection rules.
- Identify suspicious PowerShell execution.
- Detect suspicious command-and-control domain queries.
- Filter and explore detection rules.
- Inspect detection logic and MITRE ATT&CK tags.

### 3. MITRE ATT&CK Mapping
- Map detected activities to MITRE ATT&CK techniques.
- Display associated attack tactics and techniques.
- Support security investigation and threat analysis.

### 4. Threat Intelligence Integration
- Ingest STIX threat intelligence indicators.
- Match incoming events against known Indicators of Compromise (IoCs).
- Identify suspicious domains and other indicators.
- Maintain a blocklist of matched indicators.

### 5. Risk Assessment
- Evaluate alert risk using severity and confidence.
- Incorporate threat intelligence and correlation signals.
- Display risk information to support prioritization.

### 6. Attack Chain Correlation
- Group related security alerts.
- Correlate suspicious events by host and time window.
- Display chronological attack stages.
- Associate alerts with relevant MITRE ATT&CK techniques.

### 7. Alert Management
- View and filter security alerts.
- Search alerts.
- Inspect alert details.
- Review severity, confidence, risk, and detection information.

### 8. Incident Case Management
- Create investigation cases from security alerts.
- Assign cases to analysts.
- Update investigation status.
- Link multiple alerts to a case.
- Add investigation notes.

### 9. Security Analytics Dashboard
- Display alert statistics.
- Visualize severity distribution.
- Review security activity.
- Monitor investigation information.

### 10. Event Timeline
- Review security events chronologically.
- Understand the sequence of detected activities.

---

## Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | CSS |
| Charts | Recharts |
| Icons | Lucide React |
| Backend | Python, FastAPI |
| API Server | Uvicorn |
| Detection Engine | Sigma YAML Rules |
| Threat Intelligence | STIX 2.1 |
| Search Integration | OpenSearch |
| Testing | Pytest, HTTPX |
| Containerization | Docker, Docker Compose |

---

## System Architecture

```text
                 SECURITY EVENTS
                        |
                        v
                 LOG INGESTION API
                        |
                        v
                 EVENT NORMALIZATION
                        |
                        v
                  SIGMA DETECTION
                        |
              +---------+---------+
              |                   |
              v                   v
          MITRE ATT&CK       THREAT INTELLIGENCE
              |                   |
              +---------+---------+
                        |
                        v
                  ALERT GENERATION
                        |
                        v
                  RISK ASSESSMENT
                        |
                        v
                ATTACK CORRELATION
                        |
                        v
                 CASE MANAGEMENT
                        |
                        v
                 REACT DASHBOARD
```

---

## Project Structure

```text
threatlens-submission/
|
|-- backend/
|   |-- app/
|   |   |-- main.py
|   |   |-- correlator.py
|   |   |-- normalizer.py
|   |   |-- sigma_engine.py
|   |   |-- stix_ingestor.py
|   |   |-- opensearch_store.py
|   |
|   |-- requirements.txt
|   |-- Dockerfile
|   |-- replay_botsv2.py
|
|-- frontend/
|   |-- src/
|   |   |-- components/
|   |   |   |-- AlertsTable.tsx
|   |   |   |-- AlertDetailsPanel.tsx
|   |   |   |-- AnalyticsPanel.tsx
|   |   |   |-- AttackChainPanel.tsx
|   |   |   |-- EventTimeline.tsx
|   |   |   |-- SigmaRulesPanel.tsx
|   |   |
|   |   |-- App.tsx
|   |   |-- api.ts
|   |   |-- main.tsx
|   |   |-- index.css
|   |
|   |-- package.json
|   |-- package-lock.json
|
|-- rules/
|   |-- malicious_beacon_domain.yml
|   |-- suspicious_powershell.yml
|
|-- data/
|-- docs/
|-- tests/
|
|-- docker-compose.yml
|-- .env.example
|-- .gitignore
|-- README.md
```

---

## Installation and Setup

### Prerequisites

Install the following:

- Python 3.11 or compatible version
- Node.js and npm
- Git
- Visual Studio Code (recommended)

### 1. Clone the Repository

```bash
git clone https://github.com/Rijutha06/ThreatLens.git
cd ThreatLens
```

### 2. Backend Setup

Create a Python virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install backend dependencies:

```powershell
pip install -r backend/requirements.txt
```

Start the backend server:

```powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Backend URL:

`http://127.0.0.1:8000`

Interactive API documentation:

`http://127.0.0.1:8000/docs`

Health endpoint:

`http://127.0.0.1:8000/health`

### 3. Frontend Setup

Open a separate terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the local URL displayed by Vite, usually:

`http://localhost:5173`

---

## API Documentation

ThreatLens uses FastAPI to provide backend API functionality.

The interactive Swagger documentation is available at:

`http://127.0.0.1:8000/docs`

Important verified endpoints include:

| Endpoint | Description |
|---|---|
| `GET /health` | Backend health information |
| `GET /api/alerts` | Retrieve security alerts |
| `GET /api/rules` | Retrieve Sigma detection rules |
| `GET /api/correlation/chains` | Retrieve correlated attack chains |
| `/api/cases` | Incident case management |

Refer to Swagger UI for the complete endpoint list, request parameters, and response schemas.

---

## Testing

### Frontend Production Build

```powershell
cd frontend
npm run build
```

### Backend Tests

From the project root:

```powershell
python -m pytest -v
**Latest test result:** 4 passed, 1 warning (17.30 seconds).
```

### Backend Health Check

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
```

---

## Docker Deployment

The project includes a Docker Compose configuration for the backend API and OpenSearch.

Start the configured services:

```bash
docker compose up --build
```

Stop the services:

```bash
docker compose down
```

OpenSearch is an optional integration for the local fallback demonstration. When OpenSearch is disabled, the backend can operate using its fallback in-memory mode.

**Note:** In-memory data may not persist after restarting the backend.

---

## Current Project Status

The following capabilities have been implemented and tested locally:

- Security event ingestion
- Sigma rule-based detection
- MITRE ATT&CK mapping
- STIX threat intelligence ingestion
- IoC matching and blocklist
- Alert risk assessment
- Attack chain correlation
- Alert investigation and details
- Incident case creation and management
- Case assignment and investigation notes
- Security analytics dashboard
- Event timeline
- Sigma Explorer with search and severity filters
- Frontend and backend integration

The frontend production build has completed successfully.

---

## Future Enhancements

Potential improvements include:

- Persistent alert and case storage
- Expanded Sigma detection rule library
- Automated threat intelligence feeds
- Advanced behavioural detection
- Role-based access control
- Real-time security event streaming
- Improved dashboard performance
- Enhanced deployment and scalability

---

## Project Objective

ThreatLens aims to demonstrate how security event detection, threat intelligence enrichment, alert correlation, and incident investigation can be integrated into a unified platform.

The project provides a practical demonstration of workflows commonly associated with Security Operations Centre (SOC) monitoring and investigation.


**ThreatLens**

*Detect. Correlate. Investigate.*