# SysPulse
Host and network telemetry API with AI incident briefs.

## Run (Windows PowerShell)
    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -e ".[dev]"
    Copy-Item .env.example .env   # add keys, set DISK_PATH=C:\
    uvicorn app.main:app --no-proxy-headers

Linux: `python3 -m venv .venv && source .venv/bin/activate && cp .env.example .env`,
then the same `pip` and `uvicorn` commands.

Open `http://127.0.0.1:8000/` for the built-in SysPulse dashboard. API docs
(`/docs`, `/redoc`, `/openapi.json`) are disabled by default; set `ENABLE_DOCS=true`
in `.env` only when needed locally.

    Invoke-RestMethod -Method Post http://127.0.0.1:8000/collect
    Invoke-RestMethod -Method Post http://127.0.0.1:8000/summarize -ContentType application/json -Body '{}'

## Container
Set `DISK_PATH=/` in `.env`. Do not put quotes around values.

    docker build -t syspulse .
    docker run --rm --env-file .env -p 127.0.0.1:8000:8000 syspulse

Send `X-API-Key`. Metrics reflect the container's view, not the whole host.

## Sample incident (illustrative, not captured output)
Request:

    {"log_excerpt": "ERROR write failed: No space left on device (client 10.0.0.9)"}

Response:

    {"severity": "high",
     "summary": "Writes are failing because the disk is out of space.",
     "evidence": ["Log reports: No space left on device"],
     "remediation_checklist": ["Check usage by directory", "Review log rotation"]}

## Security limits
- Redaction is pattern-based and can miss things. Hostnames, usernames, file paths
  and interface names are not reliably removed. Do not send sensitive logs.
- Localhost skips the API key. Behind a reverse proxy every caller looks local, so
  do not deploy that way without changing `authorize`.
- There is no TLS or rate limiting.
