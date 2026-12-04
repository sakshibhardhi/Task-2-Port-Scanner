"""
Authorized Local Port & Service Inspector
=========================================
A beginner-friendly, authorized Python port scanner that checks TCP ports
exclusively on the local loopback address (127.0.0.1) and maps open ports
to common service names.

Security Notice:
    This tool is strictly restricted to 127.0.0.1 for educational and
    authorized local diagnostics only. External IP addresses and domain
    names are rejected.
"""

import argparse
import concurrent.futures
import math
import socket
import sys
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

PROJECT_TITLE = "Authorized Local Port & Service Inspector"
AUTHORIZED_HOST = "127.0.0.1"
MIN_PORT = 1
MAX_PORT = 65535
DEFAULT_START_PORT = 1
DEFAULT_END_PORT = 1024
DEFAULT_TIMEOUT = 0.5
MAX_TIMEOUT = 10.0
DEFAULT_WORKERS = 100
MAX_WORKERS = 500

# Mapping of well-known port numbers to their common service names.
COMMON_SERVICES: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    143: "IMAP",
    443: "HTTPS",
    445: "Microsoft-DS (SMB)",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
}


@dataclass(frozen=True)
class PortScanResult:
    """Represents the scan outcome for a single TCP port."""

    port: int
    is_open: bool
    service: str
    status: str  # "OPEN" or "CLOSED"
    error: Optional[str] = None


@dataclass(frozen=True)
class ScanSummary:
    """Aggregated results and metadata for a completed port scan."""

    target: str
    start_port: int
    end_port: int
    total_scanned: int
    open_ports: List[PortScanResult]
    closed_ports: List[PortScanResult]
    duration_seconds: float

    @property
    def total_open(self) -> int:
        return len(self.open_ports)

    @property
    def total_closed(self) -> int:
        return len(self.closed_ports)


def validate_target(target: str) -> str:
    """
    Ensure the scan target is strictly 127.0.0.1.

    Rejects external IP addresses, hostnames, and domain names to enforce
    localhost-only scanning.
    """
    if not isinstance(target, str):
        raise ValueError("Target must be a string and strictly equal to '127.0.0.1'.")

    cleaned = target.strip()
    if cleaned != AUTHORIZED_HOST:
        raise ValueError(
            f"Unauthorized target '{target}'. Security policy restricts scanning "
            f"exclusively to {AUTHORIZED_HOST} (external IPs and domains are not allowed)."
        )
    return cleaned


def validate_port_range(start_port: int, end_port: int) -> Tuple[int, int]:
    """
    Validate that start_port and end_port form a valid TCP port range (1-65535).
    """
    # Guard against booleans, since bool is a subclass of int in Python.
    if isinstance(start_port, bool) or not isinstance(start_port, int):
        raise ValueError(f"Invalid start port '{start_port}': must be an integer.")
    if isinstance(end_port, bool) or not isinstance(end_port, int):
        raise ValueError(f"Invalid end port '{end_port}': must be an integer.")

    if start_port < MIN_PORT or start_port > MAX_PORT:
        raise ValueError(
            f"Start port {start_port} is out of range ({MIN_PORT}-{MAX_PORT})."
        )
    if end_port < MIN_PORT or end_port > MAX_PORT:
        raise ValueError(
            f"End port {end_port} is out of range ({MIN_PORT}-{MAX_PORT})."
        )
    if start_port > end_port:
        raise ValueError(
            f"Invalid port range: start port ({start_port}) cannot be greater "
            f"than end port ({end_port})."
        )

    return start_port, end_port


def validate_timeout(timeout: float) -> float:
    """Validate that socket connection timeout is a finite positive number."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"Invalid timeout '{timeout}': must be a number.")
    timeout_float = float(timeout)
    if not math.isfinite(timeout_float) or timeout_float <= 0:
        raise ValueError("Timeout must be greater than 0 seconds.")
    if timeout_float > MAX_TIMEOUT:
        raise ValueError(f"Timeout cannot exceed {MAX_TIMEOUT} seconds.")
    return timeout_float


def validate_workers(workers: int) -> int:
    """Validate the thread pool worker count."""
    if isinstance(workers, bool) or not isinstance(workers, int):
        raise ValueError(f"Invalid worker count '{workers}': must be an integer.")
    if workers < 1 or workers > MAX_WORKERS:
        raise ValueError(f"Worker count must be between 1 and {MAX_WORKERS}.")
    return workers


def identify_service(port: int) -> str:
    """Return the common service name for a port, or 'Unknown' if unmapped."""
    return COMMON_SERVICES.get(port, "Unknown")


def scan_port(
    target: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> PortScanResult:
    """
    Check whether a single TCP port on 127.0.0.1 is open or closed.

    Uses a standard TCP connect check via socket.connect_ex with a timeout
    and closes the socket immediately afterward.
    """
    validated_target = validate_target(target)
    validate_port_range(port, port)
    validated_timeout = validate_timeout(timeout)

    service_name = identify_service(port)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(validated_timeout)
            result_code = sock.connect_ex((validated_target, port))
            if result_code == 0:
                return PortScanResult(
                    port=port,
                    is_open=True,
                    service=service_name,
                    status="OPEN",
                )
            return PortScanResult(
                port=port,
                is_open=False,
                service=service_name,
                status="CLOSED",
            )
    except (socket.timeout, TimeoutError):
        return PortScanResult(
            port=port,
            is_open=False,
            service=service_name,
            status="CLOSED",
            error="Connection timed out",
        )
    except OSError as exc:
        return PortScanResult(
            port=port,
            is_open=False,
            service=service_name,
            status="CLOSED",
            error=str(exc),
        )


def scan_ports(
    target: str = AUTHORIZED_HOST,
    start_port: int = DEFAULT_START_PORT,
    end_port: int = DEFAULT_END_PORT,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> ScanSummary:
    """
    Concurrently scan a range of TCP ports on 127.0.0.1 using ThreadPoolExecutor.
    """
    validated_target = validate_target(target)
    valid_start, valid_end = validate_port_range(start_port, end_port)
    validated_timeout = validate_timeout(timeout)
    validated_workers = validate_workers(workers)

    ports = list(range(valid_start, valid_end + 1))
    total_ports = len(ports)
    effective_workers = min(validated_workers, total_ports)

    results: List[PortScanResult] = []
    start_time = time.perf_counter()

    with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as executor:
        future_to_port = {
            executor.submit(scan_port, validated_target, port, validated_timeout): port
            for port in ports
        }

        completed = 0
        for future in concurrent.futures.as_completed(future_to_port):
            port = future_to_port[future]
            try:
                result = future.result()
            except Exception as exc:
                result = PortScanResult(
                    port=port,
                    is_open=False,
                    service=identify_service(port),
                    status="CLOSED",
                    error=str(exc),
                )
            results.append(result)
            completed += 1
            if progress_callback is not None:
                progress_callback(completed, total_ports)

    duration = time.perf_counter() - start_time
    results.sort(key=lambda item: item.port)

    open_ports = [item for item in results if item.is_open]
    closed_ports = [item for item in results if not item.is_open]

    return ScanSummary(
        target=validated_target,
        start_port=valid_start,
        end_port=valid_end,
        total_scanned=total_ports,
        open_ports=open_ports,
        closed_ports=closed_ports,
        duration_seconds=duration,
    )


def format_results_table(
    summary: ScanSummary,
    show_closed: bool = False,
) -> str:
    """Format scan results as a clean ASCII table for terminal display."""
    rows = (
        sorted(summary.open_ports + summary.closed_ports, key=lambda item: item.port)
        if show_closed
        else summary.open_ports
    )

    if not rows:
        return "No open ports detected in the specified range."

    col_port = 8
    col_state = 10
    col_service = max(20, *(len(item.service) for item in rows))

    border = f"+{'-' * (col_port + 2)}+{'-' * (col_state + 2)}+{'-' * (col_service + 2)}+"
    header = (
        f"| {'Port':<{col_port}} "
        f"| {'State':<{col_state}} "
        f"| {'Service':<{col_service}} |"
    )

    lines = [border, header, border]
    for item in rows:
        lines.append(
            f"| {item.port:<{col_port}} "
            f"| {item.status:<{col_state}} "
            f"| {item.service:<{col_service}} |"
        )
    lines.append(border)
    return "\n".join(lines)


def format_summary(summary: ScanSummary) -> str:
    """Format the scan summary block for terminal output."""
    lines = [
        "Scan Summary",
        "-" * 40,
        f"Target IP          : {summary.target}",
        f"Port Range         : {summary.start_port}-{summary.end_port}",
        f"Total Ports Scanned: {summary.total_scanned}",
        f"Total Open Ports   : {summary.total_open}",
        f"Total Closed Ports : {summary.total_closed}",
        f"Scan Duration      : {summary.duration_seconds:.2f}s",
    ]
    return "\n".join(lines)


def print_banner(target: str, start_port: int, end_port: int, timeout: float) -> None:
    """Print the application title and scan configuration."""
    separator = "=" * 60
    print(separator)
    print(f"  {PROJECT_TITLE}")
    print("  Authorized Localhost-Only Diagnostic Tool")
    print(separator)
    print(f"Target IP  : {target} (Localhost Only)")
    print(f"Port Range : {start_port}-{end_port}")
    print(f"Timeout    : {timeout:.2f}s per port")
    print(separator)


def render_progress(completed: int, total: int) -> None:
    """Display a clean single-line scanning progress indicator."""
    if total <= 0:
        return

    is_tty = sys.stdout.isatty()
    step = 1 if (is_tty and total <= 200) else max(1, total // 20)
    if completed != total and completed % step != 0:
        return

    percent = (completed / total) * 100
    bar_width = 25
    filled = int(bar_width * completed / total)
    bar = "#" * filled + "-" * (bar_width - filled)
    prefix = "\r" if is_tty else ""
    suffix = "\n" if (completed == total or not is_tty) else ""
    sys.stdout.write(
        f"{prefix}Scanning Progress: [{bar}] {completed}/{total} ports ({percent:5.1f}%){suffix}"
    )
    sys.stdout.flush()


def prompt_for_port_range() -> Tuple[int, int]:
    """Prompt the user interactively for start and end ports when CLI flags are omitted."""
    print(f"{PROJECT_TITLE} (Localhost: {AUTHORIZED_HOST})")
    print("Press Enter to use defaults or enter custom port numbers (1-65535).")

    raw_start = input(f"Start port [{DEFAULT_START_PORT}]: ").strip()
    raw_end = input(f"End port [{DEFAULT_END_PORT}]: ").strip()

    try:
        start_port = int(raw_start) if raw_start else DEFAULT_START_PORT
        end_port = int(raw_end) if raw_end else DEFAULT_END_PORT
    except ValueError as exc:
        raise ValueError("Port numbers must be valid integers.") from exc

    return validate_port_range(start_port, end_port)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build and configure the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            f"{PROJECT_TITLE} — Scan TCP ports on {AUTHORIZED_HOST} only "
            "and identify common local services."
        )
    )
    parser.add_argument(
        "-t",
        "--target",
        default=AUTHORIZED_HOST,
        help=f"Target IP address (restricted strictly to {AUTHORIZED_HOST}).",
    )
    parser.add_argument(
        "-s",
        "--start",
        type=int,
        default=None,
        help=f"Starting port number ({MIN_PORT}-{MAX_PORT}). Default: {DEFAULT_START_PORT}.",
    )
    parser.add_argument(
        "-e",
        "--end",
        type=int,
        default=None,
        help=f"Ending port number ({MIN_PORT}-{MAX_PORT}). Default: {DEFAULT_END_PORT}.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Socket connection timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Maximum concurrent worker threads (1-{MAX_WORKERS}, default: {DEFAULT_WORKERS}).",
    )
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="Include closed ports in the results table in addition to open ports.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for the Authorized Local Port & Service Inspector."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        target = validate_target(args.target)
        timeout = validate_timeout(args.timeout)
        workers = validate_workers(args.workers)

        if args.start is None and args.end is None:
            if sys.stdin.isatty():
                start_port, end_port = prompt_for_port_range()
            else:
                start_port, end_port = DEFAULT_START_PORT, DEFAULT_END_PORT
        else:
            start_port = DEFAULT_START_PORT if args.start is None else args.start
            end_port = DEFAULT_END_PORT if args.end is None else args.end
            start_port, end_port = validate_port_range(start_port, end_port)

        print_banner(target, start_port, end_port, timeout)

        summary = scan_ports(
            target=target,
            start_port=start_port,
            end_port=end_port,
            timeout=timeout,
            workers=workers,
            progress_callback=render_progress,
        )

        print()
        print(format_results_table(summary, show_closed=args.show_closed))
        print()
        print(format_summary(summary))
        return 0

    except ValueError as exc:
        print(f"Input/Security Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nScan cancelled by user.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Unexpected Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
