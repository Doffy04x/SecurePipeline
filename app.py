import logging
from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse

app = FastAPI(title="SecurePipeline", docs_url=None, redoc_url=None)
REPORT = Path(__file__).parent / "reports" / "security.html"


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def dashboard():
    try:
        return HTMLResponse(REPORT.read_text(encoding="utf-8"))
    except FileNotFoundError:
        logging.info("No security report available")
        return HTMLResponse("<h1>SecurePipeline</h1><p>No security report has been generated.</p>")
    except OSError:
        logging.exception("Cannot read dashboard report")
        return Response("Report unavailable", status_code=503)

