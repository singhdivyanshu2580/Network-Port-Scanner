"""
Automated unit and integration tests for NetScan - Network Port Scanner.
Uses controlled local test TCP sockets on 127.0.0.1 and a temporary SQLite database.
"""

import os
import socket
import tempfile
import threading
import time
import unittest

from app import create_app
import database
from scanner import (
    AuthorizationError,
    ValidationError,
    identify_service,
    resolve_and_authorize_target,
    scan_single_port,
    validate_scan_request,
)


def _find_closed_port() -> int:
    """Allocate and immediately close an ephemeral localhost port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ControlledTcpServer:
    """Simple controlled local TCP listener on 127.0.0.1 for testing."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._stop_event.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


class ScannerLogicTests(unittest.TestCase):
    """Tests for input validation, target authorization, and socket scanning."""

    def test_authorized_targets_allowed(self):
        ip_v4, family = resolve_and_authorize_target("127.0.0.1")
        self.assertEqual(ip_v4, "127.0.0.1")
        self.assertEqual(family, socket.AF_INET)

        local_ip, _ = resolve_and_authorize_target("localhost")
        self.assertIn(local_ip, ("127.0.0.1", "::1"))

    def test_unauthorized_targets_rejected(self):
        with self.assertRaises(AuthorizationError):
            resolve_and_authorize_target("8.8.8.8")

        with self.assertRaises(AuthorizationError):
            resolve_and_authorize_target("example.com")

    def test_validation_rules(self):
        with self.assertRaises(ValidationError):
            validate_scan_request("localhost", "custom", 0, 80, 0.5)

        with self.assertRaises(ValidationError):
            validate_scan_request("localhost", "custom", 100, 50, 0.5)

        with self.assertRaises(ValidationError):
            validate_scan_request("localhost", "custom", 1, 3000, 0.5)

        with self.assertRaises(ValidationError):
            validate_scan_request("localhost", "quick", timeout=10.0)

        valid = validate_scan_request("localhost", "standard", timeout=0.5)
        self.assertEqual(len(valid["ports"]), 1024)

    def test_controlled_open_and_closed_ports(self):
        closed_port = _find_closed_port()
        with ControlledTcpServer() as server:
            open_res = scan_single_port("127.0.0.1", socket.AF_INET, server.port, 2.5)
            self.assertEqual(open_res["status"], "Open")
            self.assertEqual(open_res["protocol"], "TCP")

            closed_res = scan_single_port("127.0.0.1", socket.AF_INET, closed_port, 2.5)
            self.assertEqual(closed_res["status"], "Closed")

    def test_service_mapping(self):
        svc, _ = identify_service(22)
        self.assertEqual(svc, "SSH")
        svc_https, _ = identify_service(443)
        self.assertEqual(svc_https, "HTTPS")


class DatabaseAndApiTests(unittest.TestCase):
    """Integration tests for SQLite persistence and Flask REST APIs."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_scanner.db")
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE_PATH": self.db_path,
                "RATE_LIMIT_MAX_SCANS": 100,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_pages_render_successfully(self):
        for route in ["/", "/scanner", "/history", "/ports", "/about"]:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, f"Route {route} failed")

    def test_ports_reference_api(self):
        resp = self.client.get("/api/ports")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertGreaterEqual(data["count"], 14)

        filtered = self.client.get("/api/ports?q=SSH")
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.get_json()["ports"][0]["port"], "22")

    def test_api_rejects_unauthorized_and_invalid_requests(self):
        unauth = self.client.post(
            "/api/scan",
            json={"target": "8.8.8.8", "scan_mode": "quick", "timeout": 0.5},
        )
        self.assertEqual(unauth.status_code, 403)

        bad_port = self.client.post(
            "/api/scan",
            json={
                "target": "localhost",
                "scan_mode": "custom",
                "start_port": 500,
                "end_port": 100,
                "timeout": 0.5,
            },
        )
        self.assertEqual(bad_port.status_code, 400)

    def test_full_scan_history_dashboard_and_delete_flow(self):
        with ControlledTcpServer() as server:
            # Scan a small custom range including the controlled open server port
            start_port = max(1, server.port - 1)
            end_port = min(65535, server.port + 1)

            start_resp = self.client.post(
                "/api/scan",
                json={
                    "target": "127.0.0.1",
                    "scan_mode": "custom",
                    "start_port": start_port,
                    "end_port": end_port,
                    "timeout": 2.5,
                },
            )
            self.assertEqual(start_resp.status_code, 202)
            scan_id = start_resp.get_json()["scan_id"]

            # Poll until completed
            status_data = None
            for _ in range(80):
                status_resp = self.client.get(f"/api/scan/status/{scan_id}")
                self.assertEqual(status_resp.status_code, 200)
                status_data = status_resp.get_json()
                if status_data["status"] == "completed":
                    break
                time.sleep(0.1)

            self.assertIsNotNone(status_data)
            self.assertEqual(status_data["status"], "completed")
            self.assertGreaterEqual(status_data["open_ports"], 1)
            history_id = status_data["history_id"]
            self.assertIsNotNone(history_id)

            port_map = {r["port"]: r["status"] for r in status_data["results"]}
            self.assertEqual(port_map[server.port], "Open")

            # Verify dashboard reflects real scan statistics
            dash_resp = self.client.get("/api/dashboard")
            self.assertEqual(dash_resp.status_code, 200)
            dash = dash_resp.get_json()
            self.assertEqual(dash["total_scans"], 1)
            self.assertGreaterEqual(dash["total_open_ports"], 1)

            # Verify SQL injection attempt in search does not break table
            sqli_resp = self.client.get("/api/history?q='; DROP TABLE scans; --")
            self.assertEqual(sqli_resp.status_code, 200)
            self.assertEqual(sqli_resp.get_json()["count"], 0)

            # Verify individual scan detail retrieval and deletion
            detail_resp = self.client.get(f"/api/history/{history_id}")
            self.assertEqual(detail_resp.status_code, 200)
            self.assertEqual(len(detail_resp.get_json()["results"]), (end_port - start_port) + 1)

            del_resp = self.client.delete(f"/api/history/{history_id}")
            self.assertEqual(del_resp.status_code, 200)

            after_del = self.client.get(f"/api/history/{history_id}")
            self.assertEqual(after_del.status_code, 404)

    def test_scan_cancellation_endpoint(self):
        start_resp = self.client.post(
            "/api/scan",
            json={
                "target": "127.0.0.1",
                "scan_mode": "standard",
                "timeout": 0.5,
            },
        )
        self.assertEqual(start_resp.status_code, 202)
        scan_id = start_resp.get_json()["scan_id"]

        cancel_resp = self.client.post(f"/api/scan/cancel/{scan_id}")
        self.assertIn(cancel_resp.status_code, (200, 409))

        status_resp = self.client.get(f"/api/scan/status/{scan_id}")
        self.assertEqual(status_resp.status_code, 200)
        self.assertIn(status_resp.get_json()["status"], ("cancelled", "completed"))


if __name__ == "__main__":
    unittest.main()
