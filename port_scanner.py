#!/usr/bin/env python3
"""
Network Port Scanner - A cybersecurity tool to scan for open ports on a target host.
Uses TCP connect scanning. Only scan hosts you have permission to test.
"""

import socket
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

# Common ports to scan when no range is specified (top services + common targets)
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443
]


def resolve_host(host: str) -> Optional[str]:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple[int, str]:
    """
    Attempt TCP connection to a single port.
    Returns (port, status) where status is 'open', 'closed', or 'filtered'.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            if result == 0:
                return (port, "open")
            return (port, "closed")
    except socket.timeout:
        return (port, "filtered")
    except (socket.error, OSError):
        return (port, "filtered")


def get_service_name(port: int) -> str:
    """Return common service name for well-known ports."""
    services = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
        143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
        1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
        8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    }
    return services.get(port, "")


def run_scan(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    max_workers: int = 100,
    verbose: bool = False,
) -> list[tuple[int, str]]:
    """Run port scan with thread pool. Returns list of (port, status)."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, host, port, timeout): port for port in ports}
        for future in as_completed(futures):
            port, status = future.result()
            if status == "open":
                open_ports.append((port, status))
            if verbose or status == "open":
                service = get_service_name(port)
                svc = f" ({service})" if service else ""
                print(f"  Port {port:5d}: {status}{svc}")
    return sorted(open_ports, key=lambda x: x[0])


def parse_ports(port_spec: str) -> list[int]:
    """Parse port specification: single (80), range (1-1024), or comma-separated (80,443,8080)."""
    ports = set()
    for part in port_spec.replace(" ", "").split(","):
        if "-" in part:
            try:
                low, high = map(int, part.split("-"))
                if low > high:
                    low, high = high, low
                ports.update(range(low, high + 1))
            except ValueError:
                raise argparse.ArgumentTypeError(f"Invalid range: {part}")
        else:
            try:
                ports.add(int(part))
            except ValueError:
                raise argparse.ArgumentTypeError(f"Invalid port: {part}")
    return sorted(ports)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Network Port Scanner - Scan for open TCP ports on a target host.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py 192.168.1.1
  python port_scanner.py scanme.nmap.org -p 1-1000
  python port_scanner.py 10.0.0.1 -p 80,443,8080 -t 2 -v
        """,
    )
    parser.add_argument(
        "target",
        help="Target host (IP address or hostname)",
    )
    parser.add_argument(
        "-p", "--ports",
        default="common",
        metavar="SPEC",
        help="Ports to scan: 'common', single (80), range (1-1024), or list (80,443,8080). Default: common",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        metavar="SEC",
        help="Connection timeout per port in seconds (default: 1.0)",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=100,
        metavar="N",
        help="Max concurrent threads (default: 100)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show all ports (open, closed, filtered); default shows only open",
    )
    args = parser.parse_args()

    host = args.target
    ip = resolve_host(host)
    if ip is None:
        print(f"Error: Could not resolve host '{host}'")
        return
    if ip != host:
        print(f"Resolved {host} -> {ip}\n")

    if args.ports.lower() == "common":
        ports = COMMON_PORTS
        print(f"Scanning {len(ports)} common ports on {ip}...")
    else:
        ports = parse_ports(args.ports)
        print(f"Scanning {len(ports)} ports on {ip}...")

    print("-" * 40)
    open_ports = run_scan(
        ip,
        ports,
        timeout=args.timeout,
        max_workers=args.workers,
        verbose=args.verbose,
    )
    print("-" * 40)
    print(f"Open ports: {len(open_ports)}")
    for port, _ in open_ports:
        service = get_service_name(port)
        svc = f" ({service})" if service else ""
        print(f"  {port}{svc}")


if __name__ == "__main__":
    main()
