# Postmortem Bug Bounty — Web, Docker & Baza de Date (Lincă Bianca-Alexandra)

**Testare Bug Bounty realizată de:** Mosoarca Nicoleta-Elisa & Mutu Razvan  
**Responsabil remedieri (Web, Docker, MySQL):** Lincă Bianca-Alexandra  
**Versiune testată:** `main` (PR #12, commit `4a4f1aa`, înainte de release `v1.0`)  
**Status:** Remedieri integrate în `main` prin PR #13 (`fix/bug-bounty-web-db`)

---

## 1. Cronologie & Impact (Web, Docker & DB)

* **Hardening inițial (PR #9 – PR #12):** adăugarea headerelor de securitate (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`), paginarea API, rularea ca utilizator non-root (`appuser`), `no-new-privileges:true` și limite de resurse Docker.
* **Bug Bounty:** evaluarea proiectului de către echipa Mosoarca Nicoleta-Elisa & Mutu Razvan; pe zona Web/Docker/DB nu au fost găsite vulnerabilități de tip RCE, SQL Injection sau Stored XSS, ci expunerea neautentificată a dashboard-ului, secrete implicite în configurare și riscuri de blocare/eroare la scrierea sincronă sau input-uri foarte lungi.
* **Remedieri (PR #13):** aplicarea și testarea tuturor fix-urilor Web, Docker și MySQL, urmate de integrarea în `main`.

---

## 2. Finding-uri Vizate pe Partea de Web, Docker & DB

| # | Severitate | Fișiere vizate | Vulnerabilitate | Status |
| :--- | :--- | :--- | :--- | :--- |
| 1 | HIGH | `src/web/app.py`, `docker-compose.yml` | Dashboard și API-uri publice fără autentificare, expuse pe toate interfețele (`8000:8000`) | Rezolvat |
| 2 | MEDIUM | `docker-compose.yml`, `src/storage/db.py` | Credențiale MySQL implicite și hardcodate în repository | Rezolvat |
| 4 | MEDIUM | `src/storage/db.py`, `src/main.py` | Operații MySQL sincrone/blocante executate în bucla `asyncio` | Rezolvat |
| 5 | MEDIUM | `db/init.sql`, `src/storage/db.py` | Input-uri > 255 caractere respinse de MySQL strict mode (`VARCHAR(255)`) | Rezolvat (DB) |

### Controale confirmate ca protejate
* **XSS:** Jinja2 face auto-escaping pe template-uri, iar header-ul `Content-Security-Policy` include `script-src 'none'`.
* **SQL Injection:** Inserările și interogările din `src/storage/db.py` folosesc exclusiv parametri `%s`.
* **Validare API:** Parametrii `limit` și `offset` sunt validați prin FastAPI (`Query`).
* **Izolare Docker & MySQL:** Containerul `honeypot_app` rulează ca `appuser` (non-root), cu `no-new-privileges:true` și limite CPU/RAM/PID; portul `3306` al MySQL nu este mapat pe gazdă.

---

## 3. Remedieri Implementate (`fix/bug-bounty-web-db` — PR #13)

1. **Finding #1 (`HIGH`) — Autentificare pe Dashboard & API și restricționare pe `localhost`:**
   * Am adăugat autentificare **HTTP Basic Auth** (`verify_dashboard_credentials` în `src/web/app.py`) cu verificare constant-time prin `secrets.compare_digest` și comportament *fail-closed* (accesul este respins cu `401 Unauthorized` dacă `DASHBOARD_PASSWORD` lipsește sau e greșită).
   * Rutele cu date (`/`, `/api/stats`, `/api/attempts`, `/api/commands`, `/api/export`) necesită autentificare; `/api/health` rămâne public pentru verificarea stării containerului.
   * Am adăugat `Cache-Control: no-store` în middleware-ul de securitate și am restrâns portul web din `docker-compose.yml` la `"127.0.0.1:8000:8000"`.

2. **Finding #2 (`MEDIUM`) — Eliminarea credențialelor hardcodate:**
   * Am mutat parolele MySQL și credențialele dashboard-ului într-un fișier local `.env` (ignorat de `.gitignore`) și am adăugat șablonul `.env.example` în repository.
   * `docker-compose.yml` folosește variabile de mediu obligatorii (`${VAR:?...}`), iar `src/storage/db.py` nu mai conține parola implicită `"honeypot_pass"`.

3. **Finding #4 (`MEDIUM`) — Conexiuni MySQL cu pool și scriere non-blocantă:**
   * Am înlocuit deschiderea unei conexiuni TCP noi la fiecare operație cu `MySQLConnectionPool` (inițializare lazy cu `threading.Lock`, `pool_size=5`, `connection_timeout=5`) în `src/storage/db.py`.
   * În `src/main.py` (`DatabaseEventLogger`), scrierile către MySQL apelate din serverele asincrone rulează într-un `ThreadPoolExecutor` (`loop.run_in_executor`), prevenind blocarea buclei `asyncio`.

4. **Finding #5 (`MEDIUM`, partea de DB) — Limitarea dimensiunii datelor înainte de `INSERT`:**
   * În `db/init.sql`, câmpurile `username` și `password` sunt `VARCHAR(255)`, iar `command` este `TEXT`. Am adăugat funcția `_truncate()` în `src/storage/db.py` pentru a limita preventiv câmpurile la dimensiunile schemei (`username` și `password` la `255` caractere, `session_id` la `64`, `command` la `4096`), astfel încât MySQL strict mode să nu arunce eroare și să nu piardă loguri la input-uri lungi.

5. **Verificare & Teste noi:**
   * `tests/test_api.py` și `tests/test_security.py`: verifică codul `401` pentru cereri neautentificate, credențiale greșite și absența `DASHBOARD_PASSWORD`, precum și păstrarea protecției anti-XSS și a header-ului `Cache-Control: no-store`.
   * `tests/test_storage.py`: verifică trunchierea input-urilor de 5000–10000 caractere și lipsa credențialelor DB.
   * `tests/test_core.py`: verifică faptul că `DatabaseEventLogger` execută salvarea în afara thread-ului principal `asyncio`.

---

## 4. Lecții Învățate

1. **Securizarea portului și a interfeței de administrare este obligatorie din start:** chiar dacă un serviciu rulează local în Docker, publicarea portului `8000:8000` fără autentificare expune toate datele capturate pe întreaga rețea a gazdei.
2. **Separarea secretelor din configurația de versionare:** fișierele `docker-compose.yml` trebuie să refere variabile de mediu (`.env`), nu parole implicite, iar șablonul `.env.example` păstrează configurarea reproductibilă pentru echipă.
3. **Validarea frontierelor sistemului:** atât între bucla `asyncio` și driverul sincron MySQL (`ThreadPoolExecutor` + pool), cât și între datele brute primite de la atacatori și constrângerile bazei de date (`VARCHAR(255)`).

---

## 5. Acțiuni Viitoare (Post-`v1.0`)

1. **HTTPS prin reverse proxy:** dacă interfața web ar fi expusă dincolo de `127.0.0.1` într-un mediu real, traficul HTTP Basic Auth trebuie protejat prin TLS (ex. Nginx / Caddy).
2. **Rotația credențialelor:** schimbarea periodică a parolelor din `.env` la rulări pe termen lung.
3. **Driver MySQL nativ asincron:** migrarea opțională de la `mysql-connector-python` + `ThreadPoolExecutor` la un driver nativ asincron (ex. `aiomysql`).
