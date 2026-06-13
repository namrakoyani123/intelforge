# IntelForge

**Ethical OSINT Intelligence Suite with Offline AI Analysis**

IntelForge combines open-source intelligence (OSINT) collection with local AI-powered analysis. Gather public data on domains, usernames, emails, and locations — then generate defensive intelligence reports using **Ollama** running entirely on your machine.

Version 1.1 adds multi-host API discovery on enumerated subdomains, risk scoring, SSL grading, IP/ASN lookup, optional breach check, report export, Docker support, and an enhanced dashboard.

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

- Python 3.11 or later
- Ollama (optional but recommended for full AI reports)
- Internet connection for OSINT collectors (public APIs only)

---

## Installation

### 1. Clone the repository

```bash
git clone <repository-url>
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

### 4. Set up Ollama (optional)

IntelForge works without Ollama using a built-in local analysis engine. For LLM-powered reports, install Ollama and pull a model:

```bash
ollama pull llama3.2
```

Override the default model via environment variable:

```bash
set INTELFORGE_OLLAMA_MODEL=mistral   # Windows
export INTELFORGE_OLLAMA_MODEL=mistral # macOS/Linux
```

---

## Running IntelForge

Start the server:

```bash
python run.py
```

The dashboard is served on the configured host and port (default: `127.0.0.1:8000`).

### API examples

```bash
# Health check
curl /api/health

# Domain investigation
curl -X POST /api/investigate \
  -H "Content-Type: application/json" \
  -d "{\"target\": \"example.com\", \"target_type\": \"domain\"}"

# Generate AI report (replace ID)
curl -X POST /api/investigations/1/report \
  -H "Content-Type: application/json" \
  -d "{}"
```

When testing via curl, prefix requests with your server base URL (e.g. `127.0.0.1:8000`).

---

## Usage Guide

1. Open the dashboard in your browser.
2. Select a **target type** (Web Scanner, Domain, Username, Email, or Location).
3. Enter your target and click **Launch Investigation**.
4. Review OSINT collector results in the dashboard.
5. Click **Generate Report** — uses **Ollama** when installed, otherwise the **built-in local analysis engine**.
6. Past investigations are saved and accessible from the sidebar.

### Example targets

| Type | Example |
|------|---------|
| Web Scanner | `example.com` |
| Domain | `example.com` |
| Username | `example_user` |
| Email | `security@example.com` |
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
| `GET` | `/api/investigations/{id}/report/export` | Export report as Markdown |

---

## Project Structure

```
intelforge/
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
│   │   ├── ollama.py        # Offline AI integration
│   │   └── local_report.py  # Fallback analysis engine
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
| `INTELFORGE_OLLAMA_BASE_URL` | `localhost:11434` | Ollama API address |
| `INTELFORGE_OLLAMA_MODEL` | `llama3.2` | Default LLM model |
| `INTELFORGE_HIBP_API_KEY` | _(empty)_ | Optional Have I Been Pwned API key |

---

## Web Scanner Module

The **Web Scanner** target type runs three defensive security collectors on a domain you are authorized to test:

| Collector | What it does |
|-----------|--------------|
| **subdomain_enum** | Certificate Transparency + 100+ DNS prefixes; live HTTP probe on top results |
| **api_discovery** | Scans **main domain + up to 10 subdomains** (api.*, dev.*, live hosts); common paths, OpenAPI/Swagger parse, HTML/JS extraction; includes 401/403 protected endpoints |
| **credential_scan** | Scans public files across multiple hosts for hardcoded secrets (masked output) |

> Credential values are **masked** in output. Only scan domains you own or have explicit permission to test.

---

## Docker

```bash
docker compose up --build
```

When running in Docker, point `INTELFORGE_OLLAMA_BASE_URL` to the Ollama instance on the host machine (e.g. `host.docker.internal:11434`).

---

## Deployment

IntelForge can be deployed as a Docker container on any cloud platform (Render, Railway, Fly.io, or a VPS).

**Included:** `render.yaml` for one-click deploy on Render.

**Cloud notes:**
- The app listens on the platform `PORT` automatically when deployed.
- **Ollama is optional on cloud** — the built-in local analysis engine handles AI reports when Ollama is unavailable.
- SQLite data on free tiers may reset when the service restarts (fine for demos).

**Render steps:**
1. Push this repo to GitHub.
2. Create a new **Web Service** on Render → connect the repo.
3. Set runtime to **Docker** (Render reads `render.yaml` automatically).
4. Deploy — your live URL will appear on the dashboard.

**VPS / Docker (production):**
```bash
docker compose up --build -d
```
Set `INTELFORGE_HOST=0.0.0.0` in the environment.

---

## License

MIT License — for educational and defensive security research purposes.

---

## Disclaimer

IntelForge is designed exclusively for **authorized, ethical, and educational** security research. Users are responsible for complying with all applicable laws and platform terms of service. The developers assume no liability for misuse.
