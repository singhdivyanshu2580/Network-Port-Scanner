"""
Core TCP connection-based port scanning engine for NetScan.
Uses Python's built-in socket module with bounded concurrency,
strict target authorization, and clean error classification.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import errno
import ipaddress
import re
import socket
import threading
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from config import COMMON_PORT_DETAILS, Config
import database


class ValidationError(ValueError):
    """Raised when user-supplied scan parameters are invalid."""


class AuthorizationError(PermissionError):
    """Raised when a target is not in the server-side authorized allowlist."""


HOSTNAME_PATTERN = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")


def validate_scan_request(
    target: Any,
    scan_mode: Any,
    start_port: Any = None,
    end_port: Any = None,
    timeout: Any = None,
) -> Dict[str, Any]:
    """
    Validate and normalize scan parameters before resolving or scanning.
    Returns a normalized dictionary containing target, scan_mode, ports, and timeout.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValidationError("Target IP address or hostname is required.")

    cleaned_target = target.strip()

    # Validate target syntax (either valid IP address or safe hostname characters)
    is_valid_ip = False
    try:
        ipaddress.ip_address(cleaned_target)
        is_valid_ip = True
    except ValueError:
        is_valid_ip = False

    if not is_valid_ip and not HOSTNAME_PATTERN.match(cleaned_target):
        raise ValidationError(
            "Invalid target format. Enter a valid IP address or hostname."
        )

    if not isinstance(scan_mode, str):
        raise ValidationError("Scan mode is required.")

    mode = scan_mode.strip().lower()
    if mode not in {"quick", "standard", "custom"}:
        raise ValidationError(
            "Invalid scan mode. Choose 'quick', 'standard', or 'custom'."
        )

    # Determine port list based on scan mode
    if mode == "quick":
        ports = list(Config.QUICK_SCAN_PORTS)
        port_range_label = f"Quick ({len(ports)} common ports)"
        scan_type_label = "Quick Scan"
    elif mode == "standard":
        ports = list(
            range(Config.STANDARD_SCAN_START, Config.STANDARD_SCAN_END + 1)
        )
        port_range_label = (
            f"{Config.STANDARD_SCAN_START}-{Config.STANDARD_SCAN_END}"
        )
        scan_type_label = "Standard Scan"
    else:
        try:
            s_port = int(start_port)
            e_port = int(end_port)
        except (TypeError, ValueError):
            raise ValidationError(
                "Starting and ending ports must be whole numbers."
            )

        if (
            s_port < Config.MIN_PORT
            or s_port > Config.MAX_PORT
            or e_port < Config.MIN_PORT
            or e_port > Config.MAX_PORT
        ):
            raise ValidationError(
                f"Port numbers must be between {Config.MIN_PORT} and {Config.MAX_PORT}."
            )

        if s_port > e_port:
            raise ValidationError(
                "Starting port cannot be greater than ending port."
            )

        port_count = (e_port - s_port) + 1
        if port_count > Config.MAX_CUSTOM_SCAN_PORTS:
            raise ValidationError(
                f"Custom scan range cannot exceed {Config.MAX_CUSTOM_SCAN_PORTS} ports per scan."
            )

        ports = list(range(s_port, e_port + 1))
        port_range_label = f"{s_port}-{e_port}"
        scan_type_label = "Custom Scan"

    # Validate connection timeout
    if timeout is None or timeout == "":
        parsed_timeout = Config.DEFAULT_TIMEOUT
    else:
        try:
            parsed_timeout = float(timeout)
        except (TypeError, ValueError):
            raise ValidationError("Connection timeout must be a numeric value.")

    if parsed_timeout < Config.MIN_TIMEOUT or parsed_timeout > Config.MAX_TIMEOUT:
        raise ValidationError(
            f"Connection timeout must be between {Config.MIN_TIMEOUT} and {Config.MAX_TIMEOUT} seconds."
        )

    return {
        "target_input": cleaned_target,
        "scan_mode": mode,
        "scan_type": scan_type_label,
        "port_range": port_range_label,
        "ports": ports,
        "timeout": parsed_timeout,
    }


def _is_ip_authorized(ip_str: str, target_lower: str) -> bool:
    """Check whether a resolved IP address belongs to an authorized target/network."""
    ip_obj = ipaddress.ip_address(ip_str)

    # Check configured authorized CIDR networks (loopback by default)
    for network in Config.AUTHORIZED_NETWORKS:
        if ip_obj in network:
            return True

    # Check if the IP itself is explicitly listed in the allowlist
    if ip_str.lower() in Config.AUTHORIZED_HOSTNAMES:
        return True

    # If an authorized lab hostname was configured via NETSCAN_ALLOWLIST,
    # permit private/loopback resolved addresses for that allowlisted hostname.
    if target_lower in Config.AUTHORIZED_HOSTNAMES and (
        ip_obj.is_loopback or ip_obj.is_private
    ):
        return True

    return False


def resolve_and_authorize_target(target: str) -> Tuple[str, int]:
    """
    Resolve a hostname or IP address and verify that both the target and
    resolved address are authorized by the server-side allowlist.

    Returns (resolved_ip, address_family).
    """
    target_lower = target.strip().lower()

    # Check direct IP input first
    try:
        ip_obj = ipaddress.ip_address(target_lower)
        resolved_ip = str(ip_obj)
        if not _is_ip_authorized(resolved_ip, target_lower):
            raise AuthorizationError(
                f"Target '{target}' ({resolved_ip}) is not in the authorized laboratory allowlist."
            )
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        return resolved_ip, family
    except ValueError:
        pass

    # Verify hostname is on the authorized allowlist before DNS lookup
    if target_lower not in Config.AUTHORIZED_HOSTNAMES:
        raise AuthorizationError(
            f"Target '{target}' is not authorized. Only localhost and allowlisted lab targets may be scanned."
        )

    # Resolve hostname to IP addresses
    try:
        addr_info = socket.getaddrinfo(
            target, None, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise ValidationError(f"Could not resolve hostname '{target}': {exc}")

    if not addr_info:
        raise ValidationError(f"No network addresses resolved for '{target}'.")

    # Prefer IPv4 when available (common for local lab services bound to 127.0.0.1)
    ipv4_candidates = [
        (info[4][0], info[0]) for info in addr_info if info[0] == socket.AF_INET
    ]
    ipv6_candidates = [
        (info[4][0], info[0]) for info in addr_info if info[0] == socket.AF_INET6
    ]
    candidates = ipv4_candidates + ipv6_candidates

    # Validate every resolved address against the allowlist to prevent DNS rebinding
    for candidate_ip, _ in candidates:
        if not _is_ip_authorized(candidate_ip, target_lower):
            raise AuthorizationError(
                f"Resolved address '{candidate_ip}' for '{target}' is not authorized."
            )

    return candidates[0]


def identify_service(port: int) -> Tuple[str, str]:
    """
    Identify the commonly associated service and indicative risk guidance for a TCP port.
    Note: Service mapping by port number is indicative only, not a confirmed service/version.
    """
    if port in COMMON_PORT_DETAILS:
        info = COMMON_PORT_DETAILS[port]
        return info["service"], info["risk_info"]

    try:
        service_name = socket.getservbyport(port, "tcp").upper()
    except OSError:
        service_name = "Unknown / Unassigned"

    default_risk = (
        "Port-based identification is indicative only. Verify whether this port "
        "is intentionally active, properly authenticated, and restricted to authorized hosts."
    )
    return service_name, default_risk


def scan_single_port(
    resolved_ip: str,
    address_family: int,
    port: int,
    timeout: float,
) -> Dict[str, Any]:
    """
    Attempt a standard TCP connection to a single port and classify the result as:
    - Open: TCP handshake succeeded
    - Closed: Target actively refused connection (TCP RST)
    - Inconclusive: Timed out, filtered, or unreachable
    """
    service_name, risk_info = identify_service(port)

    sock = socket.socket(address_family, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        sock.connect((resolved_ip, port))
        status = "Open"
        detail = "TCP handshake accepted"
    except ConnectionRefusedError:
        status = "Closed"
        detail = "Connection refused (TCP RST)"
    except (TimeoutError, socket.timeout):
        status = "Inconclusive"
        detail = "Connection timed out (filtered or no response)"
    except OSError as exc:
        win_err = getattr(exc, "winerror", None)
        if exc.errno == errno.ECONNREFUSED or win_err == 10061:
            status = "Closed"
            detail = "Connection refused (TCP RST)"
        elif exc.errno in (errno.ETIMEDOUT, errno.EWOULDBLOCK) or win_err in (
            10060,
            10035,
        ):
            status = "Inconclusive"
            detail = "Connection timed out (filtered or no response)"
        else:
            status = "Inconclusive"
            detail = f"Host/network unreachable ({exc.strerror or 'network error'})"
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if status == "Closed":
        port_risk = "Port is closed (not accepting TCP connections). No active listener detected."
    elif status == "Inconclusive":
        port_risk = "Connection timed out or was filtered; unable to confirm listener state."
    else:
        port_risk = risk_info

    return {
        "port": port,
        "protocol": "TCP",
        "service": service_name,
        "status": status,
        "detail": detail,
        "risk_info": port_risk,
    }


class ScanJob:
    """Represents a live or recently completed port scan job tracked in memory."""

    def __init__(
        self,
        scan_id: str,
        target_input: str,
        resolved_ip: str,
        address_family: int,
        scan_type: str,
        port_range: str,
        ports: List[int],
        timeout: float,
    ) -> None:
        self.scan_id = scan_id
        self.target_input = target_input
        self.resolved_ip = resolved_ip
        self.address_family = address_family
        self.scan_type = scan_type
        self.port_range = port_range
        self.ports = ports
        self.timeout = timeout

        self.status = "running"  # running | completed | cancelled | failed
        self.error_message: Optional[str] = None
        self.total_ports = len(ports)
        self.ports_scanned = 0
        self.open_count = 0
        self.closed_count = 0
        self.inconclusive_count = 0
        self.results: List[Dict[str, Any]] = []
        self.history_id: Optional[int] = None

        self.started_at = time.perf_counter()
        self.duration_seconds = 0.0
        self.created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        self.cancel_event = threading.Event()
        self.lock = threading.Lock()

    def to_status_dict(self) -> Dict[str, Any]:
        """Return a thread-safe JSON-serializable snapshot of scan progress."""
        with self.lock:
            progress = (
                round((self.ports_scanned / self.total_ports) * 100, 1)
                if self.total_ports > 0
                else 100.0
            )
            elapsed = (
                self.duration_seconds
                if self.status != "running"
                else round(time.perf_counter() - self.started_at, 3)
            )
            sorted_results = sorted(self.results, key=lambda r: r["port"])
            numbered_results = [
                {**row, "serial_number": idx}
                for idx, row in enumerate(sorted_results, start=1)
            ]

            return {
                "scan_id": self.scan_id,
                "history_id": self.history_id,
                "target_input": self.target_input,
                "target_ip": self.resolved_ip,
                "scan_type": self.scan_type,
                "port_range": self.port_range,
                "status": self.status,
                "error": self.error_message,
                "total_ports": self.total_ports,
                "ports_scanned": self.ports_scanned,
                "progress_percent": progress,
                "open_ports": self.open_count,
                "closed_ports": self.closed_count,
                "inconclusive_ports": self.inconclusive_count,
                "duration_seconds": elapsed,
                "created_at": self.created_at,
                "results": numbered_results,
            }


class ScanManager:
    """Manages active scan jobs, bounded worker threads, cancellation, and DB persistence."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._jobs: Dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def start_scan(
        self,
        target: Any,
        scan_mode: Any,
        start_port: Any = None,
        end_port: Any = None,
        timeout: Any = None,
    ) -> ScanJob:
        """Validate, authorize, and launch a background TCP port scan."""
        validated = validate_scan_request(
            target=target,
            scan_mode=scan_mode,
            start_port=start_port,
            end_port=end_port,
            timeout=timeout,
        )
        resolved_ip, address_family = resolve_and_authorize_target(
            validated["target_input"]
        )

        scan_id = uuid.uuid4().hex[:12]
        job = ScanJob(
            scan_id=scan_id,
            target_input=validated["target_input"],
            resolved_ip=resolved_ip,
            address_family=address_family,
            scan_type=validated["scan_type"],
            port_range=validated["port_range"],
            ports=validated["ports"],
            timeout=validated["timeout"],
        )

        with self._lock:
            # Keep memory bounded by pruning older finished jobs when needed
            if len(self._jobs) > 50:
                finished_keys = [
                    k
                    for k, v in self._jobs.items()
                    if v.status != "running"
                ]
                for key in finished_keys[:25]:
                    self._jobs.pop(key, None)
            self._jobs[scan_id] = job

        worker_thread = threading.Thread(
            target=self._run_scan_job,
            args=(job,),
            daemon=True,
        )
        worker_thread.start()
        return job

    def _run_scan_job(self, job: ScanJob) -> None:
        """Execute TCP port checks using a bounded ThreadPoolExecutor."""
        max_workers = max(1, min(Config.MAX_WORKERS, job.total_ports))

        try:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_to_port = {}
                for port in job.ports:
                    if job.cancel_event.is_set():
                        break
                    future = executor.submit(
                        self._scan_port_if_not_cancelled,
                        job,
                        port,
                    )
                    future_to_port[future] = port

                for future in as_completed(future_to_port):
                    if job.cancel_event.is_set():
                        for pending in future_to_port:
                            pending.cancel()
                        break

                    result = future.result()
                    if result is None:
                        continue

                    with job.lock:
                        job.results.append(result)
                        job.ports_scanned += 1
                        if result["status"] == "Open":
                            job.open_count += 1
                        elif result["status"] == "Closed":
                            job.closed_count += 1
                        else:
                            job.inconclusive_count += 1

            duration = round(time.perf_counter() - job.started_at, 3)

            if job.cancel_event.is_set():
                with job.lock:
                    job.duration_seconds = duration
                    job.status = "cancelled"
                return

            # Build final snapshot and persist to SQLite before marking completed
            with job.lock:
                job.duration_seconds = duration
                sorted_results = sorted(job.results, key=lambda r: r["port"])
                numbered_results = [
                    {**row, "serial_number": idx}
                    for idx, row in enumerate(sorted_results, start=1)
                ]
                summary_payload = {
                    "scan_uid": job.scan_id,
                    "target_input": job.target_input,
                    "target_ip": job.resolved_ip,
                    "scan_type": job.scan_type,
                    "port_range": job.port_range,
                    "total_ports": job.total_ports,
                    "open_ports": job.open_count,
                    "closed_ports": job.closed_count,
                    "inconclusive_ports": job.inconclusive_count,
                    "duration_seconds": duration,
                    "created_at": job.created_at,
                }

            history_id = database.save_scan(
                self.db_path,
                summary_payload,
                numbered_results,
            )

            with job.lock:
                job.history_id = history_id
                job.status = "completed"

        except Exception as exc:
            with job.lock:
                job.duration_seconds = round(
                    time.perf_counter() - job.started_at, 3
                )
                job.status = "failed"
                job.error_message = str(exc)

    @staticmethod
    def _scan_port_if_not_cancelled(
        job: ScanJob,
        port: int,
    ) -> Optional[Dict[str, Any]]:
        """Worker helper that respects cancellation before opening a socket."""
        if job.cancel_event.is_set():
            return None
        return scan_single_port(
            resolved_ip=job.resolved_ip,
            address_family=job.address_family,
            port=port,
            timeout=job.timeout,
        )

    def get_status(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Return the current status snapshot for a scan job, or None if unknown."""
        with self._lock:
            job = self._jobs.get(scan_id)
        if job is None:
            return None
        return job.to_status_dict()

    def cancel_scan(self, scan_id: str) -> Tuple[bool, str]:
        """
        Request cancellation for a running scan job.
        Returns (found, current_state_message).
        """
        with self._lock:
            job = self._jobs.get(scan_id)
        if job is None:
            return False, "Scan job not found."

        with job.lock:
            if job.status != "running":
                return True, f"Scan already {job.status}."
            job.cancel_event.set()
            job.status = "cancelled"
            job.duration_seconds = round(time.perf_counter() - job.started_at, 3)

        return True, "Scan cancellation requested."
