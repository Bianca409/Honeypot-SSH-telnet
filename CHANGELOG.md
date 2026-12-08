# Changelog — Honeypot SSH / Telnet

Toate modificările notabile implementate în cadrul proiectului (protocoale SSH & Telnet, rate limiting, arhitectură, infrastructură Docker, bază de date MySQL, API FastAPI, dashboard web, securizare și documentație).

## [1.0] — Bug Bounty Fixes & Release Final

### Security & Fixed
- Adăugată autentificare **HTTP Basic Auth** (`secrets.compare_digest`, fail-closed) pe dashboard (`/`) și rutele `/api/stats`, `/api/attempts`, `/api/commands`, `/api/export` (`src/web/app.py`).
- Restricționat portul web la interfața locală (`127.0.0.1:8000:8000`) și adăugat header `Cache-Control: no-store`.
- Eliminate parolele hardcodate din `docker-compose.yml` și `src/storage/db.py`; mutate în `.env` (ignorat de Git) cu șablon `.env.example`.
- Introdus `MySQLConnectionPool` și trunchiere automată a input-urilor lungi înainte de `INSERT` în `src/storage/db.py`.
- Mutate operațiile de scriere MySQL din `DatabaseEventLogger` (`src/main.py`) pe un `ThreadPoolExecutor` pentru a nu bloca bucla `asyncio`.
- **Finding #3 (Slowloris Telnet):** adăugat timeout la citirea liniilor prin `asyncio.wait_for` (`DEFAULT_READ_TIMEOUT`) în `src/protocols/telnet_server.py` pentru a închide conexiunile inactive sau foarte lente.
- **Finding #5 (Linii lungi / `LimitOverrunError` Telnet & limitare la stocare):** configurat `limit=MAX_LINE_BYTES` pe stream-ul Telnet, tratat explicit `asyncio.LimitOverrunError` prin golirea buffer-ului în exces fără întreruperea serverului și trunchiat input-ul la `MAX_LINE_CHARS`, completând trunchierea din `src/storage/db.py`.
- **Finding #6 (Rate limiting & limită conexiuni concurente):** introdus `ConnectionRateLimiter` (`src/core/rate_limiter.py`) cu limită de conexiuni concurente (global și per IP) și rată pe minut, integrat în `src/protocols/telnet_server.py` și `src/protocols/ssh_server.py`.
- Actualizate `README.md` și `docs/design.md` pentru configurarea `.env`, modelul de securitate și remedierile de protocol.
- Adăugate și adaptate teste automate pentru autentificare, trunchiere input-uri, lipsă credențiale DB, execuție asincronă non-blocantă, timeout Telnet, linii lungi și rate limiting (`tests/test_api.py`, `tests/test_storage.py`, `tests/test_core.py`, `tests/test_security.py`, `tests/test_ssh.py`, `src/tests/`).

### Added
- Adăugat `src/core/rate_limiter.py`, `postmortem.md` și `CHANGELOG.md`.

---

## [0.3.0] — Hardening Web & Docker

### Added
- Headere de securitate HTTP (`Content-Security-Policy` cu `script-src 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) și paginare `limit`/`offset` pe API (PR #9).
- Izolare Docker cu user non-root `appuser`, `no-new-privileges:true` și limite CPU/RAM/PID în `Dockerfile` și `docker-compose.yml` (PR #9).
- Suită de teste XSS/CSP/paginare (`tests/test_security.py`).

### Fixed
- Aliniere entrypoint Docker (`python -m src.main`), permisiuni `/app/data`, badge status `SUCCESS` în dashboard și actualizare `README.md` și `docs/design.md` (PR #11, PR #12).

---

## [0.2.0] — Protocoale SSH/Telnet, Entrypoint Unificat, Storage, API & Dashboard

### Added
- Server TCP asincron Telnet (`src/protocols/telnet_server.py`) cu filtrare secvențe IAC, mașină de stări pentru autentificare și shell Linux simulat (PR #6, PR #7).
- Server SSH asincron bazat pe `asyncssh` (`src/protocols/ssh_server.py`) cu generare automată cheie host, autentificare și shell simulat, integrat alături de Telnet, DB logger și FastAPI în entrypoint-ul unificat `src/main.py` (PR #10).
- Interogări de citire și statistici agregate în `src/storage/db.py` (top parole, top IP-uri, sumar atacuri) și teste unitare/anti-SQLi în `tests/test_storage.py` (PR #3, PR #5).
- Script de simulare atacuri `scripts/simulate_attacks.py` (PR #4).
- Endpoint-uri FastAPI (`/api/stats`, `/api/attempts`, `/api/commands`, `/api/export`) și teste `tests/test_api.py` (PR #5).
- Dashboard Web HTML/CSS cu auto-escaping Jinja2 (`src/web/templates/index.html`, `src/web/static/style.css`) (PR #8).

---

## [0.1.0] — Setup Inițial, CI, Arhitectură & MySQL

### Added
- Configurația CI (`ruff` + `pytest`) și structura inițială a proiectului (PR #2).
- `Dockerfile`, `docker-compose.yml` cu MySQL 8.0 și schema `db/init.sql` (`auth_attempts`, `shell_commands`) (PR #1).
- Documentul de arhitectură și securitate `docs/design.md` (PR #1).
- Layer inițial `src/storage/db.py` cu query-uri parametrizate `%s` anti-SQLi și scheletul FastAPI `src/web/app.py` cu endpoint-ul `/api/health` (PR #1).