# Changelog — Web, Docker, Storage & Documentație (Lincă Bianca-Alexandra)

Modificările implementate pe modulele de arhitectură, infrastructură Docker, bază de date MySQL, API FastAPI, dashboard web, securizare și documentație.

## [1.0] — Bug Bounty Fixes (PR #13 & Docs)

### Security & Fixed
* Adăugată autentificare **HTTP Basic Auth** (`secrets.compare_digest`, fail-closed) pe dashboard (`/`) și rutele `/api/stats`, `/api/attempts`, `/api/commands`, `/api/export` (`src/web/app.py`).
* Restricționat portul web la interfața locală (`127.0.0.1:8000:8000`) și adăugat header `Cache-Control: no-store`.
* Eliminate parolele hardcodate din `docker-compose.yml` și `src/storage/db.py`; mutate în `.env` (ignorat de Git) cu șablon `.env.example`.
* Introdus `MySQLConnectionPool` și trunchiere automată a input-urilor lungi înainte de `INSERT` în `src/storage/db.py`.
* Mutate operațiile de scriere MySQL din `DatabaseEventLogger` (`src/main.py`) pe un `ThreadPoolExecutor` pentru a nu bloca bucla `asyncio`.
* Actualizate `README.md` și `docs/design.md` pentru configurarea `.env` și modelul de securitate.
* Adăugate și adaptate teste automate pentru autentificare, trunchiere input-uri, lipsă credențiale DB și execuție asincronă non-blocantă (`tests/test_api.py`, `tests/test_storage.py`, `tests/test_core.py`, `tests/test_security.py`).

### Added
* Adăugat `postmortem.md` și `CHANGELOG.md`.

---

## [0.3.0] — Hardening Web & Docker

### Added
* Headere de securitate HTTP (`Content-Security-Policy` cu `script-src 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) și paginare `limit`/`offset` pe API (PR #9).
* Izolare Docker cu user non-root `appuser`, `no-new-privileges:true` și limite CPU/RAM/PID în `Dockerfile` și `docker-compose.yml` (PR #9).
* Suită de teste XSS/CSP/paginare (`tests/test_security.py`).

### Fixed
* Aliniere entrypoint Docker (`python -m src.main`), permisiuni `/app/data`, badge status `SUCCESS` în dashboard și actualizare `README.md` și `docs/design.md` (PR #11, PR #12).

---

## [0.2.0] — Storage, API & Dashboard

### Added
* Interogări de citire și statistici agregate în `src/storage/db.py` (top parole, top IP-uri, sumar atacuri) și teste unitare/anti-SQLi în `tests/test_storage.py` (PR #3, PR #5).
* Script de simulare atacuri `scripts/simulate_attacks.py` (PR #4).
* Endpoint-uri FastAPI (`/api/stats`, `/api/attempts`, `/api/commands`, `/api/export`) și teste `tests/test_api.py` (PR #5).
* Dashboard Web HTML/CSS cu auto-escaping Jinja2 (`src/web/templates/index.html`, `src/web/static/style.css`) (PR #8).

---

## [0.1.0] — Setup Inițial, Arhitectură & MySQL

### Added
* Structura inițială a proiectului, `Dockerfile`, `docker-compose.yml` cu MySQL 8.0 și schema `db/init.sql` (`auth_attempts`, `shell_commands`) (PR #1).
* Documentul de arhitectură și securitate `docs/design.md` (PR #1).
* Layer inițial `src/storage/db.py` cu query-uri parametrizate `%s` anti-SQLi și scheletul FastAPI `src/web/app.py` cu endpoint-ul `/api/health` (PR #1).
