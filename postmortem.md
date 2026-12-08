# Postmortem Bug Bounty — Honeypot SSH / Telnet

**Testare Bug Bounty realizată de:** Mosoarca Nicoleta-Elisa & Mutu Razvan  
**Responsabili remedieri:** Petrar Anamaria Alvina (Protocoale SSH/Telnet & Rate Limiting) & Lincă Bianca-Alexandra (Web, Docker & MySQL)  
**Versiune testată:** `main` (PR #12, commit `4a4f1aa`, înainte de release `v1.0`)  
**Status:** Remedieri integrate pentru release `v1.0`

---

## 1. Cronologie & Impact

- **Hardening inițial (PR #9 – PR #12):** adăugarea headerelor de securitate (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`), paginarea API, rularea ca utilizator non-root (`appuser`), `no-new-privileges:true`, limite de resurse Docker, alinierea entrypoint-ului `python -m src.main` și actualizarea documentației inițiale.
- **Bug Bounty:** evaluarea proiectului de către echipa Mosoarca Nicoleta-Elisa & Mutu Razvan; au fost identificate vulnerabilități și riscuri legate de expunerea neautentificată a dashboard-ului, secrete implicite în configurare, blocarea buclei `asyncio` la scrierea sincronă în DB, conexiuni lente de tip Slowloris pe Telnet, linii foarte lungi (`LimitOverrunError` / trunchiere) și lipsa limitării ratei/conexiunilor concurente.
- **Remedieri:** aplicarea și testarea tuturor fix-urilor pe Web, Docker, MySQL și protocoalele SSH/Telnet, urmate de integrarea în `main` pentru release-ul `v1.0`.

---

## 2. Finding-uri Vizate

| # | Severitate | Fișiere vizate | Vulnerabilitate | Status |
| :--- | :--- | :--- | :--- | :--- |
| 1 | HIGH | `src/web/app.py`, `docker-compose.yml` | Dashboard și API-uri publice fără autentificare, expuse pe toate interfețele (`8000:8000`) | Rezolvat |
| 2 | MEDIUM | `docker-compose.yml`, `src/storage/db.py` | Credențiale MySQL implicite și hardcodate în repository | Rezolvat |
| 3 | MEDIUM | `src/protocols/telnet_server.py` | Conexiuni Telnet lente / inactive menținute deschise (risc Slowloris / epuizare resurse) | Rezolvat |
| 4 | MEDIUM | `src/storage/db.py`, `src/main.py` | Operații MySQL sincrone/blocante executate în bucla `asyncio` | Rezolvat |
| 5 | MEDIUM | `src/protocols/telnet_server.py`, `db/init.sql`, `src/storage/db.py` | Linii Telnet foarte lungi (`> 64 KB` / `LimitOverrunError`) și input-uri `> 255` caractere în MySQL strict mode | Rezolvat |
| 6 | MEDIUM | `src/core/rate_limiter.py`, `src/protocols/telnet_server.py`, `src/protocols/ssh_server.py` | Lipsa limitării conexiunilor concurente (global / per IP) și a ratei de încercări pe minut | Rezolvat |

### Controale confirmate ca protejate
- **XSS:** Jinja2 face auto-escaping pe template-uri, iar header-ul `Content-Security-Policy` include `script-src 'none'`.
- **SQL Injection:** Inserările și interogările din `src/storage/db.py` folosesc exclusiv parametri `%s`.
- **Validare API:** Parametrii `limit` și `offset` sunt validați prin FastAPI (`Query`).
- **Izolare Docker & MySQL:** Containerul `honeypot_app` rulează ca `appuser` (non-root), cu `no-new-privileges:true` și limite CPU/RAM/PID; portul `3306` al MySQL nu este mapat pe gazdă.

---

## 3. Remedieri Implementate

### A. Protocoale SSH & Telnet și Rate Limiting (Petrar Anamaria Alvina)

1. **Finding #3 (`MEDIUM`) — Protecție Slowloris pe Telnet (`src/protocols/telnet_server.py`):**
   - Citirea liniilor în `_read_line` este încadrată cu `asyncio.wait_for(..., timeout=self.read_timeout)` (`DEFAULT_READ_TIMEOUT = 30.0`), astfel încât conexiunile care nu transmit o linie completă în intervalul limită expiră (`TimeoutError`) și sunt închise curat în blocul `finally`.

2. **Finding #5 (`MEDIUM`, partea de Telnet) — Limită de linie și tratarea `LimitOverrunError` (`src/protocols/telnet_server.py`):**
   - Serverul TCP pornește cu `limit=MAX_LINE_BYTES` (`4096` octeți), iar `_read_line` prinde explicit `asyncio.LimitOverrunError` și apelează `_drain_overrun` pentru a consuma octeții în exces fără a lăsa excepția să întrerupă `handle_client`.
   - Metoda `_clean_input` filtrează secvențele Telnet IAC (`0xFF`) și trunchiază șirul rezultat la `MAX_LINE_CHARS` (`1024` caractere).

3. **Finding #6 (`MEDIUM`) — Limitarea conexiunilor concurente și rate limiting (`src/core/rate_limiter.py`, `src/protocols/telnet_server.py`, `src/protocols/ssh_server.py`):**
   - Am implementat `ConnectionRateLimiter` protejat prin `asyncio.Lock` pentru a controla numărul maxim de conexiuni simultane globale (`max_global_connections`), conexiunile simultane per IP (`max_per_ip_connections`) și rata de încercări pe fereastră glisantă (`max_attempts_per_minute` pe `window_seconds`).
   - În `TelnetHoneypotServer`, conexiunile care depășesc limita primesc `RATE_LIMIT_MSG` și sunt închise, iar slotul este eliberat în `finally` la închiderea sesiunii; în `HoneypotSSHServer` / `SSHHoneypotServer`, verificarea și eliberarea slotului sunt legate de ciclul de viață al conexiunii (`connection_made` / `connection_lost`), iar `validate_password` verifică rata de încercări.

### B. Web, Docker & Baza de Date (Lincă Bianca-Alexandra)

1. **Finding #1 (`HIGH`) — Autentificare pe Dashboard & API și restricționare pe `localhost`:**
   - Autentificare **HTTP Basic Auth** (`verify_dashboard_credentials` în `src/web/app.py`) cu verificare constant-time prin `secrets.compare_digest` și comportament *fail-closed* (`401 Unauthorized` dacă `DASHBOARD_PASSWORD` lipsește sau este greșită).
   - Rutele cu date (`/`, `/api/stats`, `/api/attempts`, `/api/commands`, `/api/export`) necesită autentificare; `/api/health` rămâne disponibil pentru healthcheck.
   - Adăugat `Cache-Control: no-store` în middleware-ul de securitate și restricționat portul web din `docker-compose.yml` la `"127.0.0.1:8000:8000"`.

2. **Finding #2 (`MEDIUM`) — Eliminarea credențialelor hardcodate:**
   - Parolele MySQL și credențialele dashboard-ului sunt mutate într-un fișier local `.env` (ignorat de `.gitignore`), cu șablonul `.env.example` în repository.
   - `docker-compose.yml` folosește variabile de mediu obligatorii (`${VAR:?...}`), iar `src/storage/db.py` nu mai conține parola implicită `"honeypot_pass"`.

3. **Finding #4 (`MEDIUM`) — Conexiuni MySQL cu pool și scriere non-blocantă:**
   - Înlocuirea deschiderii unei conexiuni TCP noi la fiecare operație cu `MySQLConnectionPool` (`threading.Lock`, `pool_size=5`, `connection_timeout=5`) în `src/storage/db.py`.
   - În `DatabaseEventLogger` (`src/main.py`), scrierile către MySQL apelate din serverele asincrone rulează într-un `ThreadPoolExecutor` (`loop.run_in_executor`), evitând blocarea buclei `asyncio`.

4. **Finding #5 (`MEDIUM`, partea de DB) — Limitarea dimensiunii datelor înainte de `INSERT`:**
   - În `db/init.sql`, `username` și `password` sunt `VARCHAR(255)`, iar `command` este `TEXT`; `_truncate()` din `src/storage/db.py` limitează preventiv câmpurile la dimensiunile schemei (`255` caractere pentru `username`/`password`, `64` pentru `session_id`, `4096` pentru `command`) pentru a evita erorile MySQL strict mode și pierderea logurilor la input-uri lungi.

### C. Verificare & Teste

- `tests/test_api.py` și `tests/test_security.py`: verifică `401` la cereri neautentificate, credențiale greșite și lipsa `DASHBOARD_PASSWORD`, precum și protecția anti-XSS și header-ul `Cache-Control: no-store`.
- `tests/test_storage.py`: verifică trunchierea input-urilor de `5000–10000` caractere și lipsa credențialelor implicite.
- `tests/test_core.py`: verifică execuția salvării în `DatabaseEventLogger` în afara thread-ului principal `asyncio`.
- Teste și verificări pe protocoale & rate limiter (`tests/test_ssh.py`, `src/tests/`, `ruff check .` și `pytest`): acoperă comportamentul serverelor de protocol și noile limite de timeout, lungime de linie și rată.

---

## 4. Lecții Învățate

1. **Protocoalele expuse în rețea au nevoie de limite explicite de timp, buffer și rată:** fără timeout la citire, limită pe dimensiunea liniei (`StreamReader` / `LimitOverrunError`) și limitare a conexiunilor/încercărilor, un honeypot poate fi ținut ocupat prin conexiuni lente sau payload-uri supradimensionate.
2. **Securizarea portului și a interfeței de administrare este obligatorie din start:** publicarea `8000:8000` fără autentificare expune datele capturate pe interfețele gazdei, iar `127.0.0.1` + HTTP Basic Auth reduc semnificativ suprafața de atac.
3. **Separarea secretelor din configurare:** parolele și credențialele trebuie ținute în `.env` (cu `.env.example` ca șablon), nu hardcodate în compose sau cod.
4. **Respectarea frontierelor `asyncio` și a schemei bazei de date:** izolarea I/O-ului sincron MySQL prin pool și `ThreadPoolExecutor`, precum și trunchierea la nivelul protocolului și al stratului de stocare, mențin stabilitatea întregului sistem.

---

## 5. Acțiuni Viitoare (Post-`v1.0`)

1. **HTTPS prin reverse proxy:** dacă interfața web este expusă dincolo de `127.0.0.1` într-un mediu real, traficul HTTP Basic Auth trebuie protejat prin TLS (ex. Nginx / Caddy).
2. **Rotația credențialelor:** schimbarea periodică a parolelor din `.env` la rulări pe termen lung.
3. **Driver MySQL nativ asincron:** migrarea opțională de la `mysql-connector-python` + `ThreadPoolExecutor` la un driver nativ asincron (ex. `aiomysql`).