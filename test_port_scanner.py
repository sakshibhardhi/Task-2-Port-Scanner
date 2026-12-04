"""
Unit tests for Authorized Local Port & Service Inspector (port_scanner.py).
Uses Python's built-in unittest framework.
"""

import contextlib
import io
import socket
import threading
import unittest
from unittest.mock import MagicMock, patch

import port_scanner


def _get_unused_localhost_port() -> int:
    """Bind an ephemeral socket on 127.0.0.1 and release it to obtain a closed port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as temp_sock:
        temp_sock.bind(("127.0.0.1", 0))
        return temp_sock.getsockname()[1]


class TestLocalhostOnlyRestriction(unittest.TestCase):
    """Verify strict 127.0.0.1-only enforcement across validation, API, and CLI."""

    def test_accepts_only_loopback_ip(self):
        self.assertEqual(port_scanner.validate_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(port_scanner.validate_target(" 127.0.0.1 "), "127.0.0.1")

    def test_rejects_external_ips_and_domains(self):
        forbidden_targets = [
            "8.8.8.8",
            "192.168.1.1",
            "10.0.0.1",
            "0.0.0.0",
            "127.0.0.2",
            "::1",
            "localhost",
            "example.com",
            "scanme.nmap.org",
            "",
            "   ",
        ]
        for target in forbidden_targets:
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    port_scanner.validate_target(target)

    def test_rejects_non_string_target(self):
        with self.assertRaises(ValueError):
            port_scanner.validate_target(127)  # type: ignore[arg-type]

    def test_scan_functions_block_unauthorized_targets(self):
        with self.assertRaises(ValueError):
            port_scanner.scan_port("8.8.8.8", 80)
        with self.assertRaises(ValueError):
            port_scanner.scan_ports("example.com", 80, 81)

    def test_cli_blocks_unauthorized_target(self):
        stderr_capture = io.StringIO()
        with contextlib.redirect_stderr(stderr_capture):
            exit_code = port_scanner.main(
                ["--target", "example.com", "--start", "80", "--end", "80"]
            )
        self.assertEqual(exit_code, 1)
        self.assertIn("127.0.0.1", stderr_capture.getvalue())


class TestPortRangeValidation(unittest.TestCase):
    """Verify validation of port numbers and port ranges."""

    def test_valid_port_ranges(self):
        self.assertEqual(port_scanner.validate_port_range(1, 1024), (1, 1024))
        self.assertEqual(port_scanner.validate_port_range(80, 80), (80, 80))
        self.assertEqual(port_scanner.validate_port_range(1, 65535), (1, 65535))

    def test_invalid_port_boundaries(self):
        invalid_ranges = [
            (0, 80),
            (-1, 80),
            (1, 65536),
            (70000, 70005),
            (500, 100),
            (True, 80),
            (1, False),
            ("1", 80),
        ]
        for start, end in invalid_ranges:
            with self.subTest(start=start, end=end):
                with self.assertRaises(ValueError):
                    port_scanner.validate_port_range(start, end)  # type: ignore[arg-type]

    def test_cli_rejects_invalid_port_range(self):
        stderr_capture = io.StringIO()
        with contextlib.redirect_stderr(stderr_capture):
            exit_code = port_scanner.main(["--start", "500", "--end", "100"])
        self.assertEqual(exit_code, 1)
        self.assertIn("cannot be greater", stderr_capture.getvalue())


class TestServiceIdentification(unittest.TestCase):
    """Verify common port-to-service name mappings."""

    def test_required_common_services(self):
        expected_services = {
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
        for port, expected_name in expected_services.items():
            with self.subTest(port=port):
                self.assertEqual(port_scanner.identify_service(port), expected_name)

    def test_unknown_service_fallback(self):
        self.assertEqual(port_scanner.identify_service(59999), "Unknown")


class TestTimeoutAndErrorHandling(unittest.TestCase):
    """Verify socket timeout validation and graceful socket error handling."""

    def test_invalid_timeout_values(self):
        for bad_timeout in [0, -1, -0.5, 11.0, float("nan"), float("inf"), True, "1"]:
            with self.subTest(timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    port_scanner.validate_timeout(bad_timeout)  # type: ignore[arg-type]

    def test_socket_timeout_handled_gracefully(self):
        mock_socket = MagicMock()
        mock_socket.__enter__.return_value = mock_socket
        mock_socket.connect_ex.side_effect = socket.timeout("timed out")

        with patch("port_scanner.socket.socket", return_value=mock_socket):
            result = port_scanner.scan_port("127.0.0.1", 80, timeout=0.25)

        mock_socket.settimeout.assert_called_once_with(0.25)
        self.assertFalse(result.is_open)
        self.assertEqual(result.status, "CLOSED")
        self.assertEqual(result.service, "HTTP")
        self.assertEqual(result.error, "Connection timed out")

    def test_socket_oserror_handled_gracefully(self):
        mock_socket = MagicMock()
        mock_socket.__enter__.return_value = mock_socket
        mock_socket.connect_ex.side_effect = OSError("network unreachable")

        with patch("port_scanner.socket.socket", return_value=mock_socket):
            result = port_scanner.scan_port("127.0.0.1", 22, timeout=0.5)

        self.assertFalse(result.is_open)
        self.assertEqual(result.status, "CLOSED")
        self.assertEqual(result.service, "SSH")
        self.assertIn("network unreachable", result.error or "")


class TestOpenAndClosedPortDetection(unittest.TestCase):
    """Verify real open and closed port detection on 127.0.0.1."""

    def setUp(self):
        # Start a lightweight local TCP listener on an OS-assigned port.
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.bind(("127.0.0.1", 0))
        self.server_socket.listen(5)
        self.server_socket.settimeout(0.1)
        self.open_port = self.server_socket.getsockname()[1]

        self._stop_event = threading.Event()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def tearDown(self):
        self._stop_event.set()
        self.server_socket.close()
        self._accept_thread.join(timeout=1.0)

    def _accept_loop(self):
        while not self._stop_event.is_set():
            try:
                conn, _ = self.server_socket.accept()
                conn.close()
            except (socket.timeout, OSError):
                continue

    def test_detects_open_port(self):
        result = port_scanner.scan_port("127.0.0.1", self.open_port, timeout=0.5)
        self.assertTrue(result.is_open)
        self.assertEqual(result.status, "OPEN")
        self.assertEqual(result.port, self.open_port)

    def test_detects_closed_port(self):
        closed_port = _get_unused_localhost_port()
        if closed_port == self.open_port:
            closed_port = _get_unused_localhost_port()

        result = port_scanner.scan_port("127.0.0.1", closed_port, timeout=0.5)
        self.assertFalse(result.is_open)
        self.assertEqual(result.status, "CLOSED")
        self.assertEqual(result.port, closed_port)

    def test_concurrent_range_scan_and_summary(self):
        summary = port_scanner.scan_ports(
            target="127.0.0.1",
            start_port=self.open_port,
            end_port=self.open_port,
            timeout=0.5,
            workers=10,
        )
        self.assertEqual(summary.target, "127.0.0.1")
        self.assertEqual(summary.total_scanned, 1)
        self.assertEqual(summary.total_open, 1)
        self.assertEqual(summary.total_closed, 0)
        self.assertEqual(summary.open_ports[0].port, self.open_port)

    def test_cli_end_to_end_output(self):
        stdout_capture = io.StringIO()
        with contextlib.redirect_stdout(stdout_capture):
            exit_code = port_scanner.main(
                [
                    "--start",
                    str(self.open_port),
                    "--end",
                    str(self.open_port),
                    "--timeout",
                    "0.5",
                ]
            )
        output = stdout_capture.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn(port_scanner.PROJECT_TITLE, output)
        self.assertIn("127.0.0.1", output)
        self.assertIn(str(self.open_port), output)
        self.assertIn("OPEN", output)
        self.assertIn("Total Ports Scanned: 1", output)
        self.assertIn("Total Open Ports   : 1", output)


if __name__ == "__main__":
    unittest.main()
