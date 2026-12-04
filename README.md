# Authorized Local Port & Service Inspector

A beginner-friendly, Python-based TCP port scanner built for authorized local diagnostics on **`127.0.0.1`** (localhost). This project was developed as **Task 2** for the **CodeNova Cybersecurity Internship**.

---

## 1. Project Introduction & Objective

Understanding which network ports are open on your own computer is a foundational skill in cybersecurity and system administration. Every open port represents a service listening for incoming connections—if an unnecessary service is left running, it can increase a machine's attack surface.

**Objective:**

Build a safe, lightweight, Python-based port inspection tool that scans a user-specified range of TCP ports on **`127.0.0.1` only**, detects port states, maps well-known ports to standard service associations, and prints a clean summary report in the terminal.

---

## 2. Features

- **Strict Localhost-Only Scope:** Hard-coded restriction allowing scans exclusively on `127.0.0.1` (blocks external IP addresses and domain names).
- **Custom Port Range Scanning:** Specify any valid TCP port range (`1` to `65535`) via CLI arguments or interactive prompts.
- **Open & Closed Port Detection:** Uses TCP connection checks (`socket.connect_ex`) to identify `OPEN` and `CLOSED` ports.
- **Common Service Identification:** Maps standard port numbers to their well-known service associations:
  - `21` → **FTP**
  - `22` → **SSH**
  - `23` → **Telnet**
  - `25` → **SMTP**
  - `53` → **DNS**
  - `80` → **HTTP**
  - `110` → **POP3**
  - `135` → **MSRPC**
  - `143` → **IMAP**
  - `443` → **HTTPS**
  - `445` → **Microsoft-DS (SMB)**
  - `3306` → **MySQL**
  - `5432` → **PostgreSQL**
  - `8080` → **HTTP-Proxy**
- **Socket Timeouts:** Configurable per-port connection timeouts prevent the scanner from hanging on unresponsive ports.
- **Concurrent Scanning:** Uses `concurrent.futures.ThreadPoolExecutor` to scan port ranges efficiently in parallel.
- **Clean Terminal UI:** Displays project title, target IP, port range, live progress bar, formatted results table, and a scan summary (total scanned, open, closed, and duration).
- **Automated Unit Tests:** Includes a `unittest` suite covering open/closed detection, service mapping, input validation, timeout/error handling, and localhost-only enforcement.

---

## 3. Technologies Used

This project uses **100% Python Standard Library** modules—no paid APIs or external third-party packages are required:

- **Python 3.8+**
- `socket` — TCP socket creation, connection checks, and timeouts
- `argparse` — Command-line argument parsing and help menu
- `concurrent.futures` — Multi-threaded port scanning (`ThreadPoolExecutor`)
- `sys` — Progress output flushing and clean process exit codes
- `unittest` — Automated test suite (`test_port_scanner.py`)

---

## 4. How Port Scanning & Service Identification Work

A **TCP port** is a numbered communication endpoint (`1`–`65535`) used by applications to receive network traffic.

When this tool checks a port on `127.0.0.1`, it performs a standard **TCP Connect check**:

1. It creates an IPv4 TCP socket (`AF_INET`, `SOCK_STREAM`) with a short timeout (default `0.5` seconds).
2. It calls `sock.connect_ex(("127.0.0.1", port))`, which asks the operating system to perform a standard TCP 3-way handshake (`SYN` → `SYN-ACK` → `ACK`).
3. It classifies the port state based on the socket result and closes the socket immediately using a Python `with` context manager without sending payloads or performing intrusive probing.

### Port States Explained

| State | Meaning | Current Implementation Behavior |
| :--- | :--- | :--- |
| **OPEN** | TCP connection succeeded (`connect_ex` returned `0`), meaning an application is actively listening on that port. | Reported with `status="OPEN"` and `is_open=True`. |
| **CLOSED** | TCP connection was not established. This can happen when no application is listening or when a connection error occurs. | Reported with `status="CLOSED"` and `is_open=False`. |
| **TIMEOUT / FILTERED** | Connection did not respond within the configured timeout (often caused by packet filtering or an unresponsive endpoint). | **Not currently reported as a separate status.** In `scan_port`, `socket.timeout` / `TimeoutError` (and `OSError`) are caught and recorded with `status="CLOSED"` and an `error` detail (such as `"Connection timed out"`). Separating timeouts into a distinct `TIMEOUT` / `FILTERED` state is listed under [Future Improvements](#11-future-improvements). |

### Standard Service Name Associations

Service names shown in the `Service` column (for example, `22` → `SSH`, `80` → `HTTP`, `135` → `MSRPC`, `443` → `HTTPS`, `445` → `Microsoft-DS (SMB)`) are **standard port associations** looked up from the `COMMON_SERVICES` dictionary by port number alone (with `"Unknown"` for unmapped ports).

> **Important:** A standard service name does **not** confirm which application is actually running on that port. Because this tool performs only non-intrusive TCP connect checks without banner grabbing or protocol fingerprinting, a custom or different program could be listening on a well-known port.

---

## 5. Project Structure

```text
Task-2 Port Scanner/
├── screenshots/
│   ├── localhost_security_check.png  # Screenshot of external target block
│   ├── port_scan_output.png          # Screenshot of localhost port scan output
│   └── unit_test_results.png         # Screenshot of unittest suite results
├── port_scanner.py                   # Main CLI application and scanning engine
├── test_port_scanner.py              # Unit tests using Python's unittest framework
├── requirements.txt                  # Dependency note (Standard Library only)
└── README.md                         # Project documentation
```

---

## 6. How to Install and Run

### Prerequisites

- Python **3.8 or newer** installed on your system.
- No external packages are needed (`requirements.txt` uses only built-in modules).

### Setup (Optional)

Open the project folder in **VS Code** or **Antigravity**, open the integrated terminal, and optionally verify Python and dependencies:

```bash
python --version
pip install -r requirements.txt
```

### Running the Scanner

#### Option A: Command-Line Arguments (Recommended)

```bash
python port_scanner.py --start 1 --end 1024
```

#### Option B: Interactive Mode

Run without `--start` or `--end` to be prompted for a port range:

```bash
python port_scanner.py
```

#### Option C: View All Options

```bash
python port_scanner.py --help
```

---

## 7. Example Commands

Scan well-known ports (`1`–`1024`):

```bash
python port_scanner.py --start 1 --end 1024
```

Scan a focused range with a custom timeout (`0.3`s) and show closed ports in the table too:

```bash
python port_scanner.py --start 20 --end 85 --timeout 0.3 --show-closed
```

Scan a single port (e.g., port `80`) with custom worker count:

```bash
python port_scanner.py -s 80 -e 80 -w 10
```

Verify that unauthorized external targets are blocked:

```bash
python port_scanner.py --target 8.8.8.8 --start 80 --end 80
```

Run the automated test suite:

```bash
python -m unittest -v test_port_scanner.py
```

---

## 8. Sample Output

```text
============================================================
  Authorized Local Port & Service Inspector
  Authorized Localhost-Only Diagnostic Tool
============================================================
Target IP  : 127.0.0.1 (Localhost Only)
Port Range : 1-1024
Timeout    : 0.50s per port
============================================================
Scanning Progress: [#########################] 1024/1024 ports (100.0%)

+----------+------------+----------------------+
| Port     | State      | Service              |
+----------+------------+----------------------+
| 135      | OPEN       | MSRPC                |
| 445      | OPEN       | Microsoft-DS (SMB)   |
+----------+------------+----------------------+

Scan Summary
----------------------------------------
Target IP          : 127.0.0.1
Port Range         : 1-1024
Total Ports Scanned: 1024
Total Open Ports   : 2
Total Closed Ports : 1022
Scan Duration      : 5.67s
```

*(Note: Open ports displayed will depend on which services are currently running on your local machine.)*

---

## 9. Testing Results

Automated tests are implemented in `test_port_scanner.py` using Python's built-in `unittest` framework.

### Latest Verified Run

- **Command:** `python -m unittest -v test_port_scanner.py`
- **Result:** **17 passed, 0 failed** (`Ran 17 tests in 0.619s — OK`)

### Test Coverage Breakdown

- `TestLocalhostOnlyRestriction` (5 tests) — Confirms `127.0.0.1` is accepted and external IPs, domains, and invalid types are blocked across validation, scan functions, and CLI.
- `TestPortRangeValidation` (3 tests) — Confirms valid boundaries (`1`–`65535`) pass and out-of-range, reversed, or non-integer inputs raise `ValueError` / exit code `1`.
- `TestServiceIdentification` (2 tests) — Confirms all 14 mapped ports return expected service names and unmapped ports fall back to `"Unknown"`.
- `TestTimeoutAndErrorHandling` (3 tests) — Confirms invalid timeouts are rejected and `socket.timeout` / `OSError` are handled gracefully.
- `TestOpenAndClosedPortDetection` (4 tests) — Confirms real `OPEN` and `CLOSED` TCP port detection on `127.0.0.1`, concurrent range summaries, and end-to-end CLI output.

---

## 10. Screenshots

### Port Scan Output

![Localhost Port Scan Output](screenshots/port_scan_output.png)

### Localhost-Only Security Restriction

![Unauthorized Target Blocked](screenshots/localhost_security_check.png)

### Unit Test Execution

![Unit Test Results](screenshots/unit_test_results.png)

---

## 11. Future Improvements

- **Dedicated `TIMEOUT` / `FILTERED` State:** Update `scan_port` to distinguish `socket.timeout` / `TimeoutError` from active connection refusals (`CLOSED`) so timed-out ports are clearly labeled as `TIMEOUT` or `FILTERED` in the results table and summary.
- **Non-Intrusive Local Service Verification:** Add an optional flag for safe protocol/banner inspection on `127.0.0.1` open ports to help distinguish standard port associations from actual running applications.
- **Exportable Reports:** Support `--output` options to save scan summaries in JSON or CSV format for documentation and auditing.
- **IPv6 Loopback (`::1`) Support:** Optionally allow authorized inspection of `::1` alongside `127.0.0.1` while maintaining strict localhost-only enforcement.

---

## 12. Ethical Considerations & Safety Restrictions

Port scanning must **only** be performed on systems you own or have explicit written authorization to test. Scanning third-party servers, company networks, or public IP addresses without permission can violate computer misuse laws and acceptable-use policies.

To keep this project strictly educational and safe:

- **Hard-coded Target Lock:** Only `127.0.0.1` is permitted. Passing any other IP address (e.g., `8.8.8.8`, `192.168.1.1`) or domain name (e.g., `example.com`) raises a security error and terminates immediately.
- **Non-Intrusive Checks:** Only standard TCP connection availability is checked; no exploitation, brute forcing, fuzzing, or vulnerability payloads exist in the codebase.
- **Strict Input Validation:** Port numbers (`1`–`65535`), ranges (`start <= end`), timeouts (`0 < timeout <= 10.0s`), and worker thread counts (`1`–`500`) are all validated before execution.
