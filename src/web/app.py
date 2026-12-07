"""FastAPI Backend și Dashboard Web pentru SSH/Telnet Honeypot."""

import json
import os
import secrets
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from src.storage import db

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="SSH/Telnet Honeypot API",
    description="API și Dashboard pentru monitorizarea atacurilor din honeypot.",
    version="1.0.0",
)
security = HTTPBasic(auto_error=False)
SECURITY_DEP = Depends(security)


def verify_dashboard_credentials(
    credentials: Optional[HTTPBasicCredentials] = SECURITY_DEP,  # noqa: UP045
) -> str:
    """Verifică credențialele HTTP Basic folosind comparație constant-time."""
    expected_user = os.getenv("DASHBOARD_USER", "admin")
    expected_password = os.getenv("DASHBOARD_PASSWORD", "")

    if not expected_password or credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Autentificare necesară",
            headers={"WWW-Authenticate": "Basic"},
        )

    valid_user = secrets.compare_digest(
        credentials.username.encode("utf-8"),
        expected_user.encode("utf-8"),
    )
    valid_pass = secrets.compare_digest(
        credentials.password.encode("utf-8"),
        expected_password.encode("utf-8"),
    )
    if not (valid_user and valid_pass):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credențiale invalide",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


AUTH_DEP = Depends(verify_dashboard_credentials)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Adaugă headere CSP și protecție anti-XSS/clickjacking pe toate răspunsurile."""
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'none'; "
        "style-src 'self'; "
        "img-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")


@app.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    _user: str = AUTH_DEP,
):
    """Randează pagina principală a Dashboard-ului Web (cu auto-escaping XSS)."""
    context = {
        "request": request,
        "summary": db.get_summary_stats(),
        "top_passwords": db.get_top_passwords(limit=10),
        "top_ips": db.get_top_ips(limit=10),
        "recent_attempts": db.get_recent_auth_attempts(limit=50),
        "recent_commands": db.get_recent_shell_commands(limit=50),
    }
    return templates.TemplateResponse(request, "index.html", context)


@app.get("/api/health")
def health_check():
    """Verifică starea serverului web."""
    return {"status": "ok", "service": "honeypot-backend"}


@app.get("/api/stats")
def get_stats(_user: str = AUTH_DEP):
    """Returnează statisticile agregate (top parole, top IP-uri, totaluri)."""
    return {
        "summary": db.get_summary_stats(),
        "top_passwords": db.get_top_passwords(limit=10),
        "top_ips": db.get_top_ips(limit=10),
    }


@app.get("/api/attempts")
def get_recent_attempts(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _user: str = AUTH_DEP,
):
    """Returnează cele mai recente tentative de autentificare captate (paginate)."""
    return {"attempts": db.get_recent_auth_attempts(limit=limit, offset=offset)}


@app.get("/api/commands")
def get_recent_commands(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _user: str = AUTH_DEP,
):
    """Returnează comenzile rulate de atacatori în fake shell (paginate)."""
    return {"commands": db.get_recent_shell_commands(limit=limit, offset=offset)}


@app.get("/api/export")
def export_json(
    limit: int = Query(200, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _user: str = AUTH_DEP,
):
    """Exportă logurile în format JSON (cu limită și paginare)."""
    export_data = {
        "export_metadata": {
            "service": "SSH/Telnet Honeypot",
            "version": "1.0",
            "limit": limit,
            "offset": offset,
        },
        "summary": db.get_summary_stats(),
        "top_passwords": db.get_top_passwords(limit=20),
        "top_ips": db.get_top_ips(limit=20),
        "recent_auth_attempts": db.get_recent_auth_attempts(limit=limit, offset=offset),
        "recent_shell_commands": db.get_recent_shell_commands(limit=limit, offset=offset),
    }

    def json_serial(obj):
        if isinstance(obj, datetime):
            return obj.isoformat()
        raise TypeError(f"Tip neserializabil: {type(obj)}")

    json_content = json.dumps(export_data, indent=2, default=json_serial)

    return Response(
        content=json_content,
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=honeypot_export.json"},
    )