from datetime import datetime
import socket
import sys
import time

COMMON_PORTS = [21, 22, 80, 443, 3306, 8080]

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt",
}


def resolve_target(target):
    target = target.strip()
    if target == "":
        print("Error: Target cannot be empty.")
        return None

    try:
        resolved_ip = socket.gethostbyname(target)
        return resolved_ip
    except socket.gaierror:
        print(f"Error: Could not resolve '{target}'.")
        return None


def parse_port_input(raw_ports):
    ports = []

    for item in raw_ports.split(","):
        piece = item.strip()
        if piece == "":
            continue

        if "-" in piece:
            parts = piece.split("-")
            if len(parts) != 2 or not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
                print(f"Skipping invalid port range: '{piece}'")
                continue

            start_port = int(parts[0].strip())
            end_port = int(parts[1].strip())

            if start_port < 1 or end_port > 65535 or start_port > end_port:
                print(f"Skipping invalid port range: '{piece}' (must be 1-65535 and start <= end)")
                continue

            for port in range(start_port, end_port + 1):
                if port not in ports:
                    ports.append(port)
        else:
            if not piece.isdigit():
                print(f"Skipping invalid port: '{piece}'")
                continue

            port = int(piece)
            if port < 1 or port > 65535:
                print(f"Skipping out-of-range port: {port} (must be 1-65535)")
                continue

            if port not in ports:
                ports.append(port)

    return ports


def get_ports():
    print("\nSelect scan option:")
    print("1. Common ports")
    print("2. Custom ports")

    choice = input("Your choice (1 or 2): ").strip()

    if choice == "1":
        return COMMON_PORTS.copy()

    if choice == "2":
        raw_ports = input("Enter ports or ranges (e.g. 22,80,8000-8005): ").strip()
        if raw_ports == "":
            print("Error: Port list cannot be empty.")
            return []
        return parse_port_input(raw_ports)

    print("Error: Invalid choice.")
    return []


def get_timeout(default=1.0):
    raw_timeout = input(f"\nSocket timeout in seconds [default {default}]: ").strip()
    if raw_timeout == "":
        return default

    try:
        value = float(raw_timeout)
        if value <= 0:
            print(f"Timeout must be greater than 0. Using default ({default}s).")
            return default
        return value
    except ValueError:
        print(f"Invalid timeout '{raw_timeout}'. Using default ({default}s).")
        return default


def grab_banner(ip, port, timeout=1.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        sock.connect((ip, port))
        if port in (80, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(1024)
        banner = data.decode("utf-8", errors="ignore").strip()
        if not banner:
            return "N/A"
        first_line = banner.splitlines()[0]
        return first_line[:60]
    except (socket.timeout, OSError):
        return "N/A"
    finally:
        sock.close()


def scan_port(ip, port, timeout=1.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        result = sock.connect_ex((ip, port))
        if result == 0:
            return "OPEN"
        return "CLOSED"
    except socket.timeout:
        return "TIMED OUT"
    except OSError:
        return "ERROR"
    finally:
        sock.close()


def scan_ports(ip, ports, timeout=1.0):
    results = []
    print(f"\nStarting TCP scan on {ip}...\n")

    for port in ports:
        status = scan_port(ip, port, timeout=timeout)
        banner = grab_banner(ip, port, timeout=timeout) if status == "OPEN" else "N/A"
        results.append({"port": port, "status": status, "banner": banner})
        if status == "OPEN" and banner != "N/A":
            print(f"Port {port}: {status} ({banner})")
        else:
            print(f"Port {port}: {status}")

    return results


def filter_results(results):
    print("\nDisplay option:")
    print("1. Show all scanned ports")
    print("2. Show only OPEN ports")

    choice = input("Your choice (1 or 2): ").strip()
    if choice == "2":
        return [entry for entry in results if entry["status"] == "OPEN"]

    return results


def display_results(results):
    if not results:
        print("\nNo matching ports to display.")
        return

    print("\nPORT       STATUS       SERVICE      BANNER")
    print("-" * 64)

    for entry in results:
        port = entry["port"]
        status = entry["status"]
        service = COMMON_SERVICES.get(port, "Unknown")
        banner = entry.get("banner", "N/A")
        print(f"{port:<10} {status:<12} {service:<12} {banner}")


def calculate_summary(results, duration):
    summary = {
        "total": len(results),
        "open": 0,
        "closed": 0,
        "timed_out": 0,
        "errors": 0,
        "duration": round(duration, 2),
    }

    for entry in results:
        status = entry["status"]
        if status == "OPEN":
            summary["open"] += 1
        elif status == "CLOSED":
            summary["closed"] += 1
        elif status == "TIMED OUT":
            summary["timed_out"] += 1
        else:
            summary["errors"] += 1

    return summary


def display_summary(target, resolved_ip, summary):
    print("\n========== SCAN SUMMARY ==========")
    print(f"Target: {target}")
    print(f"Resolved IP: {resolved_ip}")
    print(f"Total ports checked: {summary['total']}")
    print(f"Open ports: {summary['open']}")
    print(f"Closed ports: {summary['closed']}")
    print(f"Timed out: {summary['timed_out']}")
    if summary["errors"] > 0:
        print(f"Errors: {summary['errors']}")
    print(f"Duration: {summary['duration']} seconds")


def save_report(target, resolved_ip, results, summary):
    choice = input("\nSave results to a text report? (y/n): ").strip().lower()
    if choice != "y":
        print("Report not saved.")
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    readable_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    filename = f"portscope_report_{timestamp}.txt"

    lines = [
        "PORTSCOPE TCP RECONNAISSANCE REPORT",
        "=" * 64,
        f"Generated:   {readable_time}",
        f"Target:      {target}",
        f"Resolved IP: {resolved_ip}",
        "",
        "SUMMARY",
        "-" * 64,
        f"Total Ports Checked: {summary['total']}",
        f"Open Ports:          {summary['open']}",
        f"Closed Ports:        {summary['closed']}",
        f"Timed Out:           {summary['timed_out']}",
    ]

    if summary["errors"] > 0:
        lines.append(f"Errors:              {summary['errors']}")

    lines.extend([
        f"Duration:            {summary['duration']} seconds",
        "",
        "PORT DETAILS",
        "-" * 64,
        f"{'PORT':<10} {'STATUS':<12} {'SERVICE':<12} {'BANNER'}",
        "-" * 64,
    ])

    for entry in results:
        port = entry["port"]
        status = entry["status"]
        service = COMMON_SERVICES.get(port, "Unknown")
        banner = entry.get("banner", "N/A")
        lines.append(f"{port:<10} {status:<12} {service:<12} {banner}")

    try:
        with open(filename, "w", encoding="utf-8") as report_file:
            report_file.write("\n".join(lines) + "\n")
        print(f"Report saved to '{filename}'.")
    except OSError as exc:
        print(f"Error saving report: {exc}")


def main():
    try:
        if len(sys.argv) > 1:
            raw_target = sys.argv[1]
        else:
            raw_target = input("Enter target IP or hostname: ")

        resolved_ip = resolve_target(raw_target)
        if not resolved_ip:
            return

        print(f"Target: {raw_target.strip()}")
        print(f"Resolved IP: {resolved_ip}")

        ports = get_ports()
        if not ports:
            print("No valid ports selected. Exiting.")
            return

        timeout = get_timeout()
        start_time = time.perf_counter()
        results = scan_ports(resolved_ip, ports, timeout=timeout)
        duration = time.perf_counter() - start_time

        display_results(filter_results(results))
        summary = calculate_summary(results, duration)
        display_summary(raw_target.strip(), resolved_ip, summary)
        save_report(raw_target.strip(), resolved_ip, results, summary)
    except KeyboardInterrupt:
        print("\nScan interrupted by user. Exiting.")


if __name__ == "__main__":
    main()
