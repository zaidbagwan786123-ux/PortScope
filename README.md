# PortScope — Python TCP Port & Banner Scanner

A command-line TCP reconnaissance utility written in Python using standard-library modules (`socket`, `sys`, `time`, `datetime`).

> **Note:** Built as an AI-assisted learning project and walked through function by function to understand socket connections, input validation, CLI output formatting, and report generation.

## Features
- Resolves hostnames or IPv4 addresses (`resolve_target`)
- Supports common ports or custom comma-separated ports and ranges like `22,80,8000-8005` (`parse_port_input`, `get_ports`)
- Performs TCP connect scans with configurable timeouts (`scan_port`, `scan_ports`)
- Attempts basic banner grabbing (`grab_banner`) and maps common ports to service labels
- Filters results (`All` vs. `OPEN` only), prints a scan summary, and exports timestamped `.txt` reports (`save_report`)

## Usage
```bash
python3 portscope.py

Follow the interactive prompts to enter:
Target hostname or IPv4 address (e.g., 127.0.0.1 or scanme.nmap.org)
Port selection (common or custom ports/ranges such as 22,80,443,8000-8005)
Output filter (All ports or OPEN ports only)
Optional export to a timestamped .txt report

Sample Output
Target      : 127.0.0.1 (localhost)
Ports       : 22, 80, 443, 8080
--------------------------------------------------
22/tcp   OPEN   SSH       Banner: SSH-2.0-OpenSSH_9.6p1
80/tcp   CLOSED HTTP
443/tcp  CLOSED HTTPS
8080/tcp OPEN   HTTP-Alt  Banner: N/A
--------------------------------------------------
Scan completed in 0.42s | 2 open port(s) found.
Repository Structure
portscope.py — Main CLI port scanner, banner grabber, and report exporter
README.md — Project documentation and usage guide
Disclaimer
This tool is intended strictly for educational purposes and authorized security testing on systems you own or 
have explicit written permission to test. Unauthorized port scanning may violate local laws and network policies.
