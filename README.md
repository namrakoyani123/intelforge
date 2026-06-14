# IntelForge

**Ethical OSINT Intelligence Suite with Offline AI Analysis**

**Live demo:** [https://intelforge-xq1l.onrender.com](https://intelforge-xq1l.onrender.com)

Gather public OSINT on domains, usernames, emails, and locations — run defensive exposure scans — then generate intelligence reports with **Ollama** (fully local).

> **Ethical use only.** Public data sources only. No exploitation or unauthorized access.

---

## Features

| Module | What it does | Duration |
|--------|--------------|----------|
| **Web Scanner** | Subdomains, API discovery, credential scan | ~3–4 min |
| **Domain** | DNS/WHOIS/SSL + full exposure scan + IP/ASN | ~3–4 min |
| **Email** | MX, SPF/DMARC, breach check, domain exposure scan | ~3–4 min |
| **Username** | 35+ platforms, GitHub deep dive, profile links | ~2–4 min |
| **Location** | Nominatim, Open-Meteo, Photon geocoding + context | ~1–2 min |
| **AI Reports** | Ollama or built-in local engine | ~10–30 sec |

---

## Tech Stack

FastAPI · SQLite · httpx · dnspython · Ollama · Vanilla JS dashboard

---

## Quick Start

```bash
git clone https://github.com/namrakoyani123/intelforge.git
cd intelforge
python -m venv venv
```

**Windows:** `.\venv\Scripts\Activate.ps1`  
**macOS/Linux:** `source venv/bin/activate`

```bash
pip install -r requirements.txt
ollama pull llama3.2          # optional
python run.py
```

Open **http://127.0.0.1:8000** locally, or try the [live demo](https://intelforge-xq1l.onrender.com).

**Windows — scans empty after code changes?**
```powershell
Stop-Process -Name python -Force -ErrorAction SilentlyContinue
python run.py
```

---

## Usage

1. Pick a target type → enter target → **Launch Investigation**
2. Wait **3–4 minutes** for deep scans (keep tab open)
3. Review results → **Generate Report** → export Markdown

| Type | Example |
|------|---------|
| Web Scanner | `github.com` |
| Domain | `github.com` |
| Username | `torvalds` |
| Email | `security@example.com` |
| Location | `Las Vegas, Nevada, USA` |

> Only scan authorized targets. Credential values are **masked** in output.

---

## API

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Status check |
| `POST` | `/api/investigate` | Run investigation |
| `GET` | `/api/investigations/{id}` | Get results |
| `POST` | `/api/investigations/{id}/report` | Generate AI report |

Docs: **http://127.0.0.1:8000/api/docs**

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
| `INTELFORGE_RELOAD` | off | Set `1` for dev auto-reload |
| `INTELFORGE_OLLAMA_MODEL` | `llama3.2:1b` | LLM model |
| `INTELFORGE_HIBP_API_KEY` | — | Optional breach lookup key |

---

## Docker

```bash
docker compose up --build
```

Set `INTELFORGE_OLLAMA_BASE_URL=http://host.docker.internal:11434` to use host Ollama.

---

## Project Structure

```
backend/          FastAPI app, collectors, AI, services
frontend/         Dashboard (HTML/CSS/JS)
data/             SQLite database (auto-created)
run.py            Entry point
```

---

## License

MIT — educational and defensive security research only.

## Disclaimer

Users must comply with all applicable laws and platform terms of service. Developers assume no liability for misuse.
