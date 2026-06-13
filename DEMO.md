# IntelForge — 2–3 Minute Demo Video Script

**Black Hat Zone Hackathon · Devpost Submission**

---

## Setup Before Recording

1. Start IntelForge: `python run.py`
2. Install Ollama (optional but recommended): `ollama pull llama3.2`
3. Open http://127.0.0.1:8000
4. Close unrelated tabs; use dark browser theme

---

## Script (≈2 min 30 sec)

### [0:00–0:15] Introduction
> "Hi, we're Team [NAME]. This is **IntelForge** — an ethical OSINT intelligence suite built for the Black Hat Zone hackathon. It combines open-source intelligence gathering, web attack surface scanning, and offline AI analysis — all without paid APIs."

Show dashboard header + ethical disclaimer.

### [0:15–0:55] Web Scanner Demo
1. Select **Web Scanner**
2. Enter `github.com`
3. Click **Launch Investigation**
4. Point at progress steps: Subdomain Enum → API Discovery → Credential Scan
5. When done, show **Risk Summary card**:
   - Subdomains found
   - API endpoints across multiple hosts
   - Credential scan results (masked)

> "Our web scanner enumerates subdomains via Certificate Transparency and DNS, discovers API endpoints across the main domain **and** live subdomains, and scans public files for hardcoded credentials — all values are masked for ethical use."

### [0:55–1:25] OSINT Modules
1. Quick run **Username** → `torvalds`
2. Show platform footprint table

> "IntelForge also supports domain intel with SSL grading and IP/ASN lookup, username footprinting, email analysis, and geolocation via OpenStreetMap."

(Optional: flash Domain scan showing SSL grade A)

### [1:25–2:05] Offline AI Report
1. Open the web scan investigation
2. Click **Generate AI Report**
3. Show report sections: Executive Summary, Risk Assessment, Recommendations
4. Point at **Ollama AI** or **Local Engine** badge
5. Click **Export MD**

> "Reports are generated locally using Ollama — no cloud API keys. If Ollama isn't available, our built-in analysis engine still produces structured intel briefs."

### [2:05–2:30] Tech Stack & Close
Show API Docs link → `/api/docs`

> "Built with Python, FastAPI, SQLite, and Ollama. Source code and setup instructions are on GitHub. IntelForge is designed exclusively for authorized defensive security research. Thanks for watching."

---

## Recording Tips

- Use OBS or Windows Game Bar
- 1080p, show full browser window
- Speak clearly; show mouse clicks
- Upload to YouTube (unlisted) or Google Drive (public link)

---

## Devpost Checklist

- [ ] Working prototype URL or GitHub repo
- [ ] Public GitHub with README
- [ ] Demo video link (2–3 min)
- [ ] Tech stack listed in submission
