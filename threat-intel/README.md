# Global Threat Intelligence

## Production ZeroShield integration

The ZeroShield `/app/intel` page uses the existing Node.js/Express backend and MongoDB, not this folder's separate FastAPI service. From the repository root, configure the root `.env` (see [`../.env.example`](../.env.example)) and start the existing backend with `npm start`. The React dashboard calls the shared API base at `http://127.0.0.1:3000/api`.

The Node service collects the CISA Known Exploited Vulnerabilities catalog, recent NVD CVEs, The Hacker News, and BleepingComputer when MongoDB connects, then every 30 minutes. Records are upserted into MongoDB and served from cache. Dashboard reads do not contact external feeds. The dashboard's **Refresh sources** action explicitly starts one rate-limited collection cycle.

### Express endpoints

- `GET /api/threat-intelligence` — paginated records; supports `type`, `severity`, `source`, `page`, and `limit`.
- `GET /api/threat-intelligence/stats` — counts derived from cached records and the latest successful source update.
- `GET /api/threat-intelligence/kev` — CISA KEV records.
- `GET /api/threat-intelligence/vulnerabilities` — CISA and NVD vulnerability records.
- `GET /api/threat-intelligence/news` — security news records.
- `GET /api/threat-intelligence/status` — per-source availability and refresh timestamps.
- `POST /api/threat-intelligence/refresh` — request an immediate collection; limited to one per client every five minutes.

Use the repository README for PowerShell startup and API test commands. `NVD_API_KEY` is optional; when absent, NVD's unauthenticated rate limit applies. A failed or rate-limited source is marked unavailable, while other collectors continue.

## Optional standalone Python collector

The original Python 3.11 FastAPI/SQLite collector is retained as a separate optional utility. It is not connected to the production React dashboard. Running it alongside the Express collector performs a second, independent collection into SQLite.

From the repository root:

```powershell
Set-Location C:\ZeroShield-AI\threat-intel\backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn main:app --reload
```

The standalone service listens at `http://127.0.0.1:8000` and has its own `/health`, `/threats`, and `/stats` endpoints. Configure its `CORS_ORIGINS` and optional `ABUSECH_KEY` in `threat-intel\backend\.env`. Its unit tests can be run with `python -m unittest -v` from `threat-intel\backend`.
