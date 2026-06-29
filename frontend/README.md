# Argos

Multi-agent AI security incident response platform for automated threat analysis, risk assessment, and incident reporting.

Argos analyzes security logs using a pipeline of specialized AI agents that perform incident triage, threat analysis, MITRE ATT&CK mapping, remediation planning, and report generation.

---

## Capabilities

* Incident triage and event analysis
* MITRE ATT&CK technique mapping
* Risk and severity scoring
* AI-generated remediation recommendations
* Executive and technical reporting
* Timeline reconstruction
* Confidence scoring
* Interactive analysis dashboard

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

---

## Example Scenarios

* Brute force compromise
* Insider threat activity
* Malware beaconing and command-and-control traffic

---

## Screenshots

### Dashboard

![Dashboard](screenshots/dashboard.png)

### Incident Analysis

![Incident Analysis](screenshots/incident-analysis.png)

### Multi-Agent Analysis

![Agent Pipeline](screenshots/agents.png)

### Timeline and Reporting

![Timeline](screenshots/timeline.png)

---

## Technology Stack

### Backend

* Python
* FastAPI
* OpenAI API
* Pydantic

### Frontend

* React
* TypeScript
* Vite

### Security Frameworks

* MITRE ATT&CK

---

## Project Structure

```text
backend/
│
├── agents/
├── knowledge/
├── llm_client.py
├── orchestrator.py
├── schemas.py
└── main.py

frontend/
│
└── src/

screenshots/

README.md
```

---

## Running Locally

### Backend

```bash
cd backend
source venv/bin/activate
uvicorn main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Backend:

```text
http://127.0.0.1:8000
```

Frontend:

```text
http://localhost:5173
```

---

## Future Work

* Real-time log ingestion
* Threat intelligence integrations
* PDF report generation
* Historical incident storage
* Containerized deployment

---

## License

Educational and portfolio use.
