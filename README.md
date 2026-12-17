# NetScan – Network Port Scanner

A beginner-friendly, security-hardened web-based **TCP Network Port Scanner** built with **Python, Flask, Socket Programming, SQLite, HTML5, CSS3, and Vanilla JavaScript**. Designed as a final-year B.Tech Information Technology capstone project for students preparing for **Cybersecurity Detection and Response / SOC Analyst** interviews.

---

## 1. Key Features

- **Real-Time Security Dashboard:** Displays dynamically calculated total scans, open/closed port counts, last scanned target & timestamp, an Open vs Closed SVG distribution chart, and recent scan activity.
- **TCP Port Scanner Module:**
  - **Quick Scan:** Scans 26 frequently used TCP ports.
  - **Standard Scan:** Scans well-known ports `1–1024`.
  - **Custom Scan:** User-defined port range (`1–65535`, capped at 2,000 ports per scan).
  - Live progress bar showing actual ports checked, percentage, elapsed duration, and **Cancel Scan** support.
  - Filterable results table (search bar, port status filter, service name filter) and CSV export.
- **Scan History (SQLite):** Stores completed scans with full per-port results, supports search, detail inspection modal, CSV export, and deletion.
- **Port Reference Module:** Educational reference covering common ports (`20/21`, `22`, `23`, `25`, `53`, `80`, `110`, `143`, `443`, `445`, `3306`, `3389`, `5432`, `8080`) with explanations and defensive security considerations.
- **Defensive Security Controls:** Server-side authorized target allowlist (`localhost`, `127.0.0.1`, `::1`), DNS rebinding checks, bounded concurrency, rate limiting, parameterized SQLite queries, XSS escaping, and non-debug local binding (`127.0.0.1:5000`).

---

## 2. Project Architecture Overview

```
+-----------------------+       REST / JSON       +-------------------------+
|   Web Frontend UI     | <---------------------> |     Flask Web Server    |
|  HTML5 / CSS3 / JS    |    POST /api/scan       |        (app.py)         |
|  Dashboard, Scanner,  |    GET  /api/history    |  Validation, Rate Limit |
|  History, Port Ref    |    GET  /api/dashboard  |  & Security Headers     |
+-----------------------+                         +------------+------------+
                                                               |
                                                               v
+-----------------------+                         +-------------------------+
|   SQLite Database     | <---------------------- |  TCP Scanner Engine     |
|  (instance/scanner.db)|     Parameterized SQL   |      (scanner.py)       |
|  scans & scan_results |     (database.py)       |  Allowlist + ThreadPool |
+-----------------------+                         |  + Python socket.connect|
                                                  +-------------------------+
```

---

## 3. Socket Programming & Scanning Logic Explained

NetScan uses **TCP Connect Scanning** via Python's built-in `socket` library:

1. **Input Validation (`validate_scan_request`):** Confirms valid target syntax, scan mode, port bounds (`1–65535`), range cap, and connection timeout (`0.2s–5.0s`).
2. **Target Resolution & Authorization (`resolve_and_authorize_target`):** Resolves the hostname using `socket.getaddrinfo()` and verifies that **both** the input target and every resolved IP address belong to the server-side allowlist (`config.py`).
3. **TCP Three-Way Handshake Test (`scan_single_port`):**
   - Creates a TCP socket: `socket.socket(address_family, socket.SOCK_STREAM)` with `sock.settimeout(timeout)`.
   - Calls `sock.connect((resolved_ip, port))`:
     - **Open:** `connect()` succeeds (target replied `SYN-ACK` and completed handshake).
     - **Closed:** `ConnectionRefusedError` / `ECONNREFUSED` (target actively replied `TCP RST`).
     - **Inconclusive:** `TimeoutError` / `socket.timeout` or unreachable error (likely filtered by a firewall or dropped).
4. **Indicative Service Identification:** Maps port numbers to standard services (`COMMON_PORT_DETAILS` and `socket.getservbyport`). NetScan explicitly notes that port-based service identification is **indicative only** and that an open port is **not automatically a vulnerability**.
5. **Bounded Concurrency & Persistence:** Uses `ThreadPoolExecutor` (capped at `50` workers) for fast scanning without exhausting OS sockets, then saves completed results to `instance/scanner.db`.

---

## 4. Folder Structure

```
NetworkPortScanner/
├── app.py                  # Flask application, page routes, and REST APIs
├── scanner.py              # Validation, allowlist checks, and TCP socket scanner
├── database.py             # SQLite initialization and parameterized CRUD queries
├── config.py               # Configuration, security limits, and port reference data
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── .gitignore
├── templates/              # Jinja2 HTML5 templates
│   ├── base.html
│   ├── dashboard.html
│   ├── scanner.html
│   ├── history.html
│   ├── ports.html
│   └── about.html
├── static/
│   ├── css/style.css       # Yellow & charcoal cybersecurity dashboard theme
│   ├── js/script.js        # Frontend API integration, chart, filters & CSV export
│   └── images/netscan-shield.svg
├── tests/
│   └── test_scanner.py     # Unit & API integration tests using controlled local sockets
└── instance/
    └── scanner.db          # Auto-created SQLite database
```

---

## 5. Installation & Running on Windows (VS Code)

1. **Open the Project in VS Code:**
   - Launch Visual Studio Code and open the `NetworkPortScanner` folder (`File -> Open Folder...`).
2. **Open the Integrated Terminal (`Ctrl + ~`):**
   - Optional (recommended): Create and activate a virtual environment:
     ```powershell
     python -m venv venv
     .\venv\Scripts\Activate.ps1
     ```
3. **Install Dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
4. **Run the Application:**
   ```powershell
   python app.py
   ```
5. **Access the Web Dashboard:**
   - Open your browser and navigate to:
     ```
     http://127.0.0.1:5000
     ```

### Optional: Adding Authorized Lab Targets
By default, NetScan restricts scanning to `localhost` (`127.0.0.1` / `::1`). To authorize an additional local lab VM or target IP, set the `NETSCAN_ALLOWLIST` environment variable before starting Flask:
```powershell
$env:NETSCAN_ALLOWLIST="192.168.56.101"
python app.py
```

---

## 6. Running Automated Tests

The test suite spins up a temporary controlled TCP listener on `127.0.0.1` and verifies validation, allowlist enforcement, socket scanning, SQLite persistence, and all REST API endpoints:

```powershell
python -m unittest discover -s tests -v
```

---

## 7. REST API Summary

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/scan` | Start an authorized TCP port scan |
| `GET` | `/api/scan/status/<id>` | Poll live scan progress and results |
| `POST` | `/api/scan/cancel/<id>` | Cancel an ongoing scan |
| `GET` | `/api/history` | Retrieve scan history (supports `?q=`) |
| `GET` | `/api/history/<id>` | Retrieve a single scan and its port results |
| `DELETE` | `/api/history/<id>` | Delete a scan record |
| `GET` | `/api/dashboard` | Retrieve computed dashboard statistics |
| `GET` | `/api/ports` | Retrieve common port reference entries (supports `?q=`) |

---

## 8. Ethical & Authorized Use Disclaimer

This tool is built strictly for **authorized testing, academic study, and defensive network visibility**. Only scan systems you own or have explicit permission to assess.
