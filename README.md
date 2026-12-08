# Honeypot SSH / Telnet
 
Aplicația este un serviciu-capcană (honeypot) containerizat care emulează servere **SSH** și **Telnet**, înregistrează tentativele de autentificare și comenzile rulate într-un **fake shell**, și oferă un **dashboard web** cu statistici și export JSON.

---

## Funcționalități

* **Fake Telnet (`2323`):** server TCP asincron (`asyncio`) cu banner realist, prompt de autentificare și logare a tentativelor în MySQL.
* **Fake SSH (`2222`):** server SSH (`asyncssh`) cu banner OpenSSH și interceptarea credențialelor.
* **Fake Shell:** mediu izolat în memorie cu comenzi simulate (`ls`, `whoami`, `uname`, `pwd`, `exit`) fără execuție reală pe sistem.
* **Bază de date MySQL 8.0 (`honeypot_db`):**
  * `auth_attempts` — stochează `timestamp`, `protocol`, `source_ip`, `source_port`, `username`, `password`, `status`.
  * `shell_commands` — stochează `session_id`, `timestamp`, `source_ip`, `command`.
* **Backend FastAPI & Dashboard Web (`8000`):**
  * Statistici live (total atacuri, SSH vs. Telnet, top 10 parole, top 10 IP-uri atacatoare).
  * Vizualizare ultimele tentative de login și comenzi din shell.
  * Export al logurilor în format **JSON** (`/api/export`).
* **Măsuri de securitate:**
  * Autentificare **HTTP Basic Auth** (comparație constant-time) pe dashboard și endpoint-urile API cu date, plus legare strictă pe `127.0.0.1:8000`.
  * Credențiale MySQL și dashboard gestionate prin `.env` (ignorat de Git, cu șablon `.env.example`), fără parole hardcodate în repository.
  * Query-uri SQL parametrizate (`mysql-connector` cu `MySQLConnectionPool`), trunchiere sigură a input-urilor la limitele schemei și scriere non-blocantă din `asyncio` (`ThreadPoolExecutor`).
  * Auto-escaping Jinja2 + headere stricte `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`.
  * Validare și paginare (`limit`, `offset`) pe endpoint-urile API.
  * Container `app` rulat cu utilizator non-root (`appuser`), `no-new-privileges:true` și limite de CPU/RAM/PID în Docker Compose.

---

## Cum se rulează cu Docker

1. Clonează repository-ul și intră în folderul proiectului:
   ```bash
   git clone https://github.com/Bianca409/Honeypot-SSH-telnet.git
   cd Honeypot-SSH-telnet
   ```

2. Configurează variabilele de mediu (obligatoriu înainte de pornire, deoarece `docker-compose.yml` nu conține parole hardcodate):
   ```bash
   cp .env.example .env
   ```

3. Pornește aplicația și baza de date MySQL cu o singură comandă:
   ```bash
   docker compose up --build
   ```

4. Accesează interfața web și API-ul (doar pe `localhost`, cu credențialele `DASHBOARD_USER` / `DASHBOARD_PASSWORD` din `.env`):
   * **Dashboard Web:** `http://127.0.0.1:8000/`
   * **Health check:** `http://127.0.0.1:8000/api/health`
   * **Statistici JSON:** `http://127.0.0.1:8000/api/stats`
   * **Export JSON:** `http://127.0.0.1:8000/api/export`

5. Populează baza de date cu atacuri simulate (din containerul `app`):
   ```bash
   docker compose exec app python scripts/simulate_attacks.py
   ```

---

## Endpoint-uri API

| Metodă | Rută | Auth | Descriere |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Basic Auth | Dashboard HTML cu statistici, top parole/IP-uri și loguri live |
| `GET` | `/api/health` | Public | Verifică starea backend-ului |
| `GET` | `/api/stats` | Basic Auth | Sumar atacuri, top 10 parole și top 10 IP-uri |
| `GET` | `/api/attempts?limit=50&offset=0` | Basic Auth | Tentative recente de autentificare (`limit` 1–200) |
| `GET` | `/api/commands?limit=50&offset=0` | Basic Auth | Comenzi rulate în fake shell (`limit` 1–200) |
| `GET` | `/api/export?limit=200&offset=0` | Basic Auth | Descarcă datele și statisticile în format JSON (`limit` 1–500) |

---

## Rulare teste & linter (CI local)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

ruff check .
pytest tests/
```

---

## Structura proiectului

```text
├── .github/workflows/ci.yml
├── db/
│   └── init.sql
├── docs/
│   └── design.md
├── scripts/
│   └── simulate_attacks.py
├── src/
│   ├── core/
│   │   ├── config.py
│   │   └── rate_limiter.py
│   ├── protocols/
│   │   ├── ssh_server.py
│   │   └── telnet_server.py
│   ├── storage/db.py
│   ├── web/
│   │   ├── app.py
│   │   ├── static/style.css
│   │   └── templates/index.html
│   └── main.py
├── tests/
│   ├── test_api.py
│   ├── test_core.py
│   ├── test_security.py
│   ├── test_ssh.py
│   ├── test_storage.py
│   └── test_telnet.py
├── .dockerignore
├── .env.example
├── CHANGELOG.md
├── Dockerfile
├── docker-compose.yml
├── postmortem.md
├── pyproject.toml
└── requirements.txt
```

---

## Cum am folosit AI

În realizarea proiectului am folosit asistenți AI (Gemini) ca suport de consultanță, debugging și code review, fiecare decizie de implementare fiind verificată, adaptată și testată de noi:

* **Cum ne-a ajutat:**
  * Gândirea arhitecturii inițiale (separarea pe module `storage`, `protocols`, `web`, `core`).
  * Refactoring și restructurarea codului pentru lizibilitate și respectarea regulilor de linter (`ruff`).
  * Investigarea și repararea erorilor de logică sau a testelor care picau în timpul dezvoltării (de ex. adaptarea paginării din API și baza de date astfel încât să nu strice testele vechi, plus validarea limitelor pe parametri).
  * Sugestii de code review și verificare pentru bune practici de securitate (headere CSP, validare input, limite de resurse în Docker).
* **Unde a greșit / ce a trebuit să corectăm noi:**
  * Unele sugestii au introdus incompatibilități cu versiunile noastre de biblioteci/Python (de ex. `autoescape=True` direct în `Jinja2Templates` care genera `DeprecationWarning`, sau sintaxa `|` pentru tipuri pe Python 3.9).
  * La anumite modificări (cum ar fi adăugarea paginării), propunerile inițiale schimbau formatul de răspuns așteptat de testele existente, așa că a trebuit să ajustăm logica pentru a păstra compatibilitatea.

---

## Echipă

* **Petrar Anamaria** — Core Honeypot (SSH, Telnet, Fake Shell, CI)
* **Lincă Bianca-Alexandra** — Arhitectură, Docker, MySQL, API FastAPI, Dashboard Web, Securizare, Documentație
