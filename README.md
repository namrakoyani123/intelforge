# IntelForge

**Ethical OSINT Intelligence Suite with Offline AI Analysis**

IntelForge is a Black Hat Zone hackathon project that combines open-source intelligence (OSINT) collection with local AI-powered analysis. Gather public data on domains, usernames, emails, and locations — then generate defensive intelligence reports using **Ollama** running entirely on your machine.

**v1.1** adds multi-host API discovery on enumerated subdomains, risk scoring, SSL grading, IP/ASN lookup, breach check (optional HIBP key), report export, Docker support, and an enhanced dashboard.

> **Ethical use only.** IntelForge is built for defensive security research, education, and authorized analysis. It only queries public data sources and does not perform unauthorized access, exploitation, or malware activities.

---

## Features

| Module | Capabilities |
|--------|-------------|
| **Domain Intel** | DNS records (A, AAAA, MX, NS, TXT), WHOIS lookup, SSL certificate analysis |
| **Username Footprint** | Public presence checks across GitHub, Reddit, Dev.to, GitLab, Medium, and more |
| **Email Intel** | Format validation, MX record analysis, disposable domain detection, linked domain intel |
| **Geo Intel** | Address geocoding via Nominatim (OpenStreetMap) |
| **Web Scanner** | Subdomain enumeration, API endpoint discovery, hardcoded credential detection |
| **Offline AI Reports** | Structured intelligence briefs generated locally via Ollama |
| **Web Dashboard** | Dark-themed UI for launching investigations and viewing results |

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Python 3.11+, FastAPI, Uvicorn |
| Database | SQLite (aiosqlite) |
| OSINT | dnspython, python-whois, httpx, Nominatim |
| Offline AI | Ollama (Llama 3.2, Mistral, or any local model) |
| Frontend | HTML, CSS, Vanilla JavaScript |

---

## Prerequisites

- **Python 3.11+**
- **Ollama** (optional but recommended for AI reports): [https://ollama.com](https://ollama.com)
- Internet connection for OSINT collectors (public APIs only)

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/namrakoyani123/intelforge.git
cd intelforge
```

### 2. Create a virtual environment

**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Set up Ollama (optional — for full AI reports)

IntelForge works without Ollama using a built-in local analysis engine. For deeper LLM-powered reports:

```bash
# Install Ollama from https://ollama.com, then:
ollama pull llama3.2
```

> IntelForge defaults to the `llama3.2` model. Override via environment variable:
> ```bash
> set INTELFORGE_OLLAMA_MODEL=mistral   # Windows
> export INTELFORGE_OLLAMA_MODEL=mistral # macOS/Linux
> ```

---

## Running IntelForge

### Start the server

```bash
python run.py
```

The app will be available at: **http://127.0.0.1:8000**

### Quick test (API)

```bash
# Health check
curl http://127.0.0.1:8000/api/health

# Domain investigation
curl -X POST http://127.0.0.1:8000/api/investigate \
  -H "Content-Type: application/json" \
  -d "{\"target\": \"github.com\", \"target_type\": \"domain\"}"

# Generate AI report (replace ID)
curl -X POST http://127.0.0.1:8000/api/investigations/1/report \
  -H "Content-Type: application/json" \
  -d "{}"
```

---

## Usage Guide

1. Open **http://127.0.0.1:8000** in your browser.
2. Select a **target type** (Web Scanner, Domain, Username, Email, or Location).
3. Enter your target and click **Launch Investigation**.
4. Review OSINT collector results in the dashboard.
5. Click **Generate Report** — uses **Ollama** when installed, otherwise the **built-in local analysis engine**.
6. Past investigations are saved and accessible from the sidebar.

### Demo targets

| Type | Example |
|------|---------|
| Web Scanner | `example.com` |
| Domain | `github.com` |
| Username | `torvalds` |
| Email | `security@github.com` |
| Location | `Berlin, Germany` |

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | API and Ollama status |
| `POST` | `/api/investigate` | Run a new OSINT investigation |
| `GET` | `/api/investigations` | List past investigations |
| `GET` | `/api/investigations/{id}` | Get investigation details |
| `POST` | `/api/investigations/{id}/report` | Generate offline AI report |

---

## Project Structure

```
Cyber_Hackathon/
├── backend/
│   ├── main.py              # FastAPI app
│   ├── config.py            # Settings
│   ├── database.py          # SQLite layer
│   ├── collectors/          # OSINT modules
│   │   ├── domain.py
│   │   ├── username.py
│   │   ├── email.py
│   │   ├── geo.py
│   │   └── web_scanner.py   # Subdomains, APIs, credential scan
│   ├── ai/
│   │   └── ollama.py        # Offline AI integration
│   └── services/
│       └── investigation.py # Orchestration
├── frontend/
│   ├── index.html
│   ├── css/style.css
│   └── js/app.js
├── data/                    # SQLite DB (auto-created)
├── requirements.txt
└── run.py
```

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `INTELFORGE_HOST` | `127.0.0.1` | Server host |
| `INTELFORGE_PORT` | `8000` | Server port |
| `INTELFORGE_OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama API URL |
| `INTELFORGE_OLLAMA_MODEL` | `llama3.2` | Default LLM model |

---

## Web Scanner Module

The **Web Scanner** target type runs three defensive security collectors on a domain you are authorized to test:

| Collector | What it does |
|-----------|--------------|
| **subdomain_enum** | crt.sh + 100+ DNS prefixes; live HTTP probe on top results |
| **api_discovery** | Scans **main domain + up to 10 subdomains** (api.*, dev.*, live hosts); common paths, OpenAPI/Swagger parse, HTML/JS extraction; includes 401/403 protected endpoints |
| **credential_scan** | Scans public files across multiple hosts for hardcoded secrets (masked output) |

> Credential values are **masked** in output. Only scan domains you own or have explicit permission to test.

---

## Docker

```bash
docker compose up --build
```

App runs at http://127.0.0.1:8000. Ollama on host: set `INTELFORGE_OLLAMA_BASE_URL=http://host.docker.internal:11434`.

---

## Demo Video

See **[DEMO.md](DEMO.md)** for a full 2–3 minute recording script.

---

## Run Tests

```bash
pytest tests/ -v
```

For your 2–3 minute Devpost submission:

1. Show the dashboard and explain the ethical OSINT purpose.
2. Run a **domain** investigation (`github.com`).
3. Run a **username** investigation (`torvalds`).
4. Generate an **AI report** with Ollama.
5. Highlight that AI runs **locally** with no cloud API.
6. Show investigation history and JSON collector output.

---

## License

MIT License — for educational and defensive security research purposes.

---

## Disclaimer

IntelForge is designed exclusively for **authorized, ethical, and educational** security research. Users are responsible for complying with all applicable laws and platform terms of service. The developers assume no liability for misuse.
