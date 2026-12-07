# SSH & Telnet Honeypot - System Design & Architecture Document

## 1. Prezentare Generală
Acest proiect implementează un serviciu honeypot de tip "medium-interaction" pentru protocoalele **SSH** și **Telnet**, având ca scop atragerea, capturarea și analiza încercărilor de atac prin forță brută și comenzi neautorizate într-un mediu izolat și controlat.

Sistemul este proiectat să ruleze exclusiv în containere Docker pe o rețea internă dedicată (`honeypot_net`), protejând mediul gazdă.

---

## 2. Arhitectura Sistemului

Sistemul este format din două containere principale:
1. **`honeypot_mysql`**: Container oficial MySQL 8.0, utilizat pentru persistența datelor de atac și a comenzilor din sesiuni, izolat cu volum persistent (`mysql_data`).
2. **`honeypot_app`**: Container Python 3.12 bazat pe user non-root (`appuser`), care găzduiește:
   - Serverul fals SSH (`asyncssh`) pe portul `2222`
   - Serverul fals Telnet (`asyncio`) pe portul `2323`
   - Shell-ul fals interactiv (sandbox în memorie)
   - Aplicația FastAPI (`src.web.app`) cu Dashboard-ul HTML/CSS și API-ul de Export JSON pe portul `8000`

### Diagrama Componentelor

```mermaid
flowchart TD
    subgraph ClientZone [" Rețea Externă / Clienți "]
        Attacker["Client / Atacator"]
        Admin["Admin (127.0.0.1)"]
    end

    subgraph AppContainer [" Container Docker: honeypot_app "]
        direction TB
        SSH["Fake SSH Server<br/>(Port 2222)"]
        TELNET["Fake Telnet Server<br/>(Port 2323)"]
        SHELL["Fake Shell Interactiv<br/>(ls, whoami, uname)"]
        WEB["FastAPI Dashboard & API<br/>(Port 8000)"]
        STORAGE["Storage Layer<br/>(src/storage/db.py)"]

        SSH -->|Tentative Auth| STORAGE
        TELNET -->|Tentative Auth| STORAGE
        SSH -.->|Trap Login| SHELL
        TELNET -.->|Trap Login| SHELL
        SHELL -->|Comenzi Tastate| STORAGE
        WEB -->|Citire Statistici & Export JSON| STORAGE
    end

    subgraph DBContainer [" Container Docker: honeypot_mysql "]
        MYSQL[("MySQL 8.0<br/>honeypot_db")]
        T1["auth_attempts"]
        T2["shell_commands"]
        MYSQL --- T1
        MYSQL --- T2
    end

    Attacker -->|SSH Connect| SSH
    Attacker -->|Telnet Connect| TELNET
    Admin -->|HTTP + Basic Auth| WEB
    STORAGE ==>|Interogări Parametrizate anti-SQLi| MYSQL

    classDef client fill:#f87171,stroke:#b91c1c,stroke-width:2px,color:#fff;
    classDef admin fill:#a78bfa,stroke:#6d28d9,stroke-width:2px,color:#fff;
    classDef app fill:#60a5fa,stroke:#1d4ed8,stroke-width:2px,color:#fff;
    classDef db fill:#34d399,stroke:#047857,stroke-width:2px,color:#fff;
    class Attacker client;
    class Admin admin;
    class SSH,TELNET,SHELL,WEB,STORAGE app;
    class MYSQL,T1,T2 db;
```

---

## 3. Fluxul Protocoalelor (State Machines)

### Telnet State Machine (Port `2323`)
1. **TCP Connection / Handshake**: Clientul se conectează prin TCP la portul `2323` (`honeypot_app`).
2. **Banner Sent**: Serverul trimite banner-ul (`Ubuntu 22.04.3 LTS`) și promptul `login:`.
3. **Username Received**: Se citește numele de utilizator introdus și se cere `Password:`.
4. **Password Received & Logging**: Se captează parola și se salvează tentativa în `auth_attempts` (`REJECTED` / `FAILED` sau `SUCCESS`).
5. **Decision (Reject vs. Fake Shell)**:
   - Credențialele invalide primesc `Login incorrect` (maxim 3 încercări per conexiune).
   - Credențialele capcană (ex. `root`/`root`, `admin`/`admin`) intră în **Fake Shell** și loghează comenzile în `shell_commands`.

### SSH State Machine (Port `2222`)
1. **TCP & SSH Handshake**: Clientul se conectează pe portul `2222` (`asyncssh`), se negociază versiunea și cheile (cu cheie RSA generată automat).
2. **Banner Exchange**: Se expune banner-ul SSH (`SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6`).
3. **Authentication Attempt & Logging**: Clientul trimite credențialele (`username` + `password`), iar tentativa este salvată în `auth_attempts`.
4. **Decision (Reject vs. Fake Shell)**:
   - Credențialele invalide sunt respinse.
   - Credențialele capcană deschid o sesiune interactivă sau non-interactivă în **Fake Shell**, cu logarea comenzilor în `shell_commands`.

---

## 4. Schema Bazei de Date (MySQL)

Baza de date `honeypot_db` este inițializată automat la pornire din fișierul `db/init.sql`.

### Tabel: `auth_attempts`
Înregistrează fiecare încercare de autentificare de pe protocoalele SSH sau Telnet.
| Coloană | Tip Date | Constrângeri | Descriere |
| :--- | :--- | :--- | :--- |
| `id` | INT | AUTO_INCREMENT, PRIMARY KEY | Identificator unic |
| `timestamp` | DATETIME | DEFAULT CURRENT_TIMESTAMP | Data și ora tentativei (UTC) |
| `protocol` | VARCHAR(10) | NOT NULL | Protocolul utilizat (`SSH` sau `TELNET`) |
| `source_ip` | VARCHAR(45) | NOT NULL | Adresa IP a atacatorului |
| `source_port` | INT | NOT NULL | Portul sursă al conexiunii |
| `username` | VARCHAR(255) | NOT NULL | Numele de utilizator încercat |
| `password` | VARCHAR(255) | NOT NULL | Parola încercată |
| `status` | VARCHAR(30) | DEFAULT 'REJECTED' | Stare login (`SUCCESS`, `FAILED` sau `REJECTED`) |

### Tabel: `shell_commands`
Înregistrează fiecare comandă executată de un atacator prins în shell-ul fals.
| Coloană | Tip Date | Constrângeri | Descriere |
| :--- | :--- | :--- | :--- |
| `id` | INT | AUTO_INCREMENT, PRIMARY KEY | Identificator unic |
| `session_id` | VARCHAR(64) | NOT NULL | Hash/UUID unic al sesiunii curente |
| `timestamp` | DATETIME | DEFAULT CURRENT_TIMESTAMP | Data și ora comenzii (UTC) |
| `source_ip` | VARCHAR(45) | NOT NULL | Adresa IP a atacatorului |
| `command` | TEXT | NOT NULL | Comanda exactă tastată în consolă |

---

## 5. Modelul de Securitate & Hardening (Bug Bounty Ready)

1. **Autentificare & Restricționare Acces Web/API**:
   - Dashboard-ul (`/`) și endpoint-urile cu date (`/api/stats`, `/api/attempts`, `/api/commands`, `/api/export`) sunt protejate prin **HTTP Basic Auth** (verificare constant-time cu `secrets.compare_digest`, comportament *fail-closed* dacă parola nu este configurată).
   - Portul `8000` este publicat exclusiv pe interfața locală (`127.0.0.1:8000:8000`).
2. **Gestionare Credențiale & Protecție SQL Injection (SQLi)**:
   - Credențialele MySQL și ale dashboard-ului sunt gestionate prin `.env` (ignorat în `.gitignore`, documentat în `.env.example`), fără parole hardcodate în cod.
   - Toate interogările din `src/storage/db.py` folosesc exclusiv **query-uri parametrizate** (`%s` prin `MySQLConnectionPool`), trunchiere sigură a input-urilor lungi înainte de `INSERT` și execuție non-blocantă din bucla `asyncio` printr-un `ThreadPoolExecutor` în `DatabaseEventLogger`.
3. **Prevenire Stored Cross-Site Scripting (XSS) & Clickjacking**:
   - Dashboard-ul folosește Jinja2 cu auto-escaping activat implicit (`<script>` devine `&lt;script&gt;`), dublat de headere HTTP stricte (`Content-Security-Policy` cu `script-src 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
4. **Izolare Fake Shell**:
   - Shell-ul este un mediu emulat în memorie. Nu se execută nicio comandă pe sistemul gazdă sau pe container (sunt interzise apelurile `os.system`, `subprocess` sau `eval`).
5. **Izolare Container & Rulare Non-Root**:
   - Containerul de aplicație rulează cu utilizatorul `appuser` (UID 1000), `no-new-privileges:true` și limite de resurse (`mem_limit`, `cpus`, `pids_limit`), iar containerul MySQL nu expune portul `3306` spre gazdă.