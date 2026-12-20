# Argos

![CI](https://github.com/Shruthi10101/Argos/actions/workflows/ci.yml/badge.svg)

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

## Configuration

Copy the example env files and fill them in:

```bash
cp backend/.env.example backend/.env      # OPENAI_API_KEY, ALLOWED_ORIGINS, RATE_LIMIT_PER_MINUTE
cp frontend/.env.example frontend/.env    # VITE_API_URL
```

The API starts without an OpenAI key. `/analyze` then returns a clear `503` instead of crashing.

---

## Testing

The backend has a pytest suite that runs offline. LLM calls are mocked, so no API key is needed.

```bash
cd backend
pip install -r requirements-dev.txt
pytest -v
```

It covers:

- **Triage**: IP, user and timeline extraction
- **MITRE mapping evaluation**: each scenario in `sample-data/` must map to exactly the techniques an analyst would expect, plus false-positive checks (a normal login is not "Valid Accounts")
- **Risk scoring**: severity thresholds, score cap and confidence bounds
- **Agent output parsing**: remediation bullets and executive/technical report split
- **API**: end-to-end `/analyze`, input validation, missing-key handling and rate limiting

GitHub Actions runs the tests, a frontend lint and build, and a Docker build on every push and pull request.

---

## Reproducible benchmarks

See [evaluation methodology and reference measurements](backend/benchmarks/README.md).

From the backend directory:

```bash
python -m benchmarks.evaluate_detection --strict
python -m benchmarks.measure_throughput --iterations 250
```

The versioned synthetic detection regression suite measures candidate mapping
precision, recall, F1, and exact match. The CPU benchmark measures triage and
deterministic mapping latency and throughput, separately from the optional
live AI pipeline evaluator. These measurements are not production traffic or
independent real-world detection accuracy.

---

## Deployment

### Render (one click)

`render.yaml` defines both services:

1. In Render, choose **New > Blueprint** and select this repository.
2. Set `OPENAI_API_KEY` on `argos-api`.
3. Once both services have URLs, set `ALLOWED_ORIGINS` on `argos-api` to the frontend URL and `VITE_API_URL` on `argos-web` to the backend URL. Then redeploy `argos-web`, since Vite bakes the URL in at build time.

### Docker

```bash
docker build -t argos-api backend
docker run -p 8000:8000 --env-file backend/.env argos-api
```

The public demo is protected by a per-IP rate limit (`RATE_LIMIT_PER_MINUTE`, default 10) and a 20,000-character input cap so it can't run up API costs.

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

---

## License

This project is provided for educational and portfolio purposes.