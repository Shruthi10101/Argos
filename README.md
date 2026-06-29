# Argos

AI-powered multi-agent security incident response platform that converts raw security logs into threat intelligence, MITRE ATT&CK mappings, risk assessments, remediation plans, and executive incident reports.

---

## Overview

Argos is a full-stack cybersecurity analysis platform that simulates a modern Security Operations Center (SOC) workflow using multiple AI agents. Security logs are analyzed through a multi-agent pipeline that performs:

- Incident triage
- Threat analysis
- MITRE ATT&CK mapping
- Risk scoring
- Remediation planning
- Executive report generation

The system transforms raw authentication, endpoint, firewall, and network logs into actionable incident intelligence.

---

## Features

- Multi-agent security analysis pipeline
- MITRE ATT&CK technique mapping
- AI-powered executive summaries
- Risk scoring and severity classification
- AI confidence scoring
- Incident timeline reconstruction
- Remediation recommendations
- Exportable incident reports
- Interactive React dashboard
- Multiple attack scenarios

---

## Agent Pipeline

```text
Triage Agent
      ↓
Threat Agent
      ↓
Risk Agent
      ↓
Remediation Agent
      ↓
Report Agent
```

Each agent performs a specialized task and contributes to the final incident analysis.

---

## Supported Incident Scenarios

### Brute Force Compromise

- Failed login attempts
- Credential compromise
- Suspicious outbound communication
- Data exfiltration indicators

### Insider Threat

- Sensitive file access
- USB device activity
- Unauthorized data transfer
- Credential misuse

### Malware Beaconing

- Suspicious process execution
- DNS anomalies
- Command-and-control activity
- Repeated outbound connections

---

## Technology Stack

### Backend

- Python
- FastAPI
- OpenAI API
- Pydantic

### Frontend

- React
- TypeScript
- Vite
- CSS

### Security Frameworks

- MITRE ATT&CK

---

## Project Architecture

```text
Argos
│
├── backend/
│   ├── agents/
│   ├── knowledge/
│   ├── llm_client.py
│   ├── orchestrator.py
│   ├── schemas.py
│   └── main.py
│
├── frontend/
│   ├── src/
│   └── package.json
│
├── sample-data/
│
├── screenshots/
│
└── README.md
```

---

## Running Locally

### Backend

```bash
cd backend
source venv/bin/activate
uvicorn main:app --reload
```

Backend runs at:

```text
http://127.0.0.1:8000
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

---

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Frontend runs at:

```text
http://localhost:5173
```

---

## Example Output

Argos generates:

- Severity score
- AI confidence score
- Indicators of compromise
- MITRE ATT&CK techniques
- Risk assessment
- Timeline reconstruction
- Remediation actions
- Executive incident reports

---

## Future Improvements

- Historical incident storage
- PDF report generation
- Real-time log ingestion
- Threat intelligence integrations
- SIEM integrations
- User authentication
- Docker deployment

---

## License

This project is provided for educational and portfolio purposes.