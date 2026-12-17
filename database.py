"""
SQLite database management for NetScan - Network Port Scanner.
All queries use parameterized placeholders (?) to prevent SQL injection.
"""

from contextlib import contextmanager
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional


@contextmanager
def get_connection(db_path: str) -> Iterator[sqlite3.Connection]:
    """Create a SQLite connection, enforce foreign keys, and guarantee closure."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str) -> None:
    """Initialize SQLite tables and indexes if they do not exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_uid TEXT UNIQUE,
                target_input TEXT NOT NULL,
                target_ip TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                port_range TEXT NOT NULL,
                total_ports INTEGER NOT NULL,
                open_ports INTEGER NOT NULL,
                closed_ports INTEGER NOT NULL,
                inconclusive_ports INTEGER NOT NULL,
                duration_seconds REAL NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                serial_number INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL DEFAULT 'TCP',
                service TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL,
                risk_info TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);"
        )
        conn.commit()


def save_scan(
    db_path: str,
    scan_summary: Dict[str, Any],
    results: List[Dict[str, Any]],
) -> int:
    """
    Persist a completed scan record and its individual port results.
    Returns the newly created integer Scan ID.
    """
    created_at = scan_summary.get("created_at") or datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                scan_uid,
                target_input,
                target_ip,
                scan_type,
                port_range,
                total_ports,
                open_ports,
                closed_ports,
                inconclusive_ports,
                duration_seconds,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                scan_summary.get("scan_uid"),
                scan_summary["target_input"],
                scan_summary["target_ip"],
                scan_summary["scan_type"],
                scan_summary["port_range"],
                int(scan_summary["total_ports"]),
                int(scan_summary["open_ports"]),
                int(scan_summary["closed_ports"]),
                int(scan_summary["inconclusive_ports"]),
                float(scan_summary["duration_seconds"]),
                created_at,
            ),
        )
        scan_id = int(cursor.lastrowid)

        result_rows = [
            (
                scan_id,
                int(row["serial_number"]),
                int(row["port"]),
                row.get("protocol", "TCP"),
                row["service"],
                row["status"],
                row["detail"],
                row["risk_info"],
            )
            for row in results
        ]

        if result_rows:
            conn.executemany(
                """
                INSERT INTO scan_results (
                    scan_id,
                    serial_number,
                    port,
                    protocol,
                    service,
                    status,
                    detail,
                    risk_info
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                result_rows,
            )

        conn.commit()
        return scan_id


def get_scan_history(
    db_path: str,
    search_query: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return all saved scan records ordered newest first, optionally filtered."""
    with get_connection(db_path) as conn:
        if search_query and search_query.strip():
            like_term = f"%{search_query.strip()}%"
            rows = conn.execute(
                """
                SELECT
                    id,
                    scan_uid,
                    target_input,
                    target_ip,
                    scan_type,
                    port_range,
                    total_ports,
                    open_ports,
                    closed_ports,
                    inconclusive_ports,
                    duration_seconds,
                    created_at
                FROM scans
                WHERE CAST(id AS TEXT) LIKE ?
                   OR target_input LIKE ?
                   OR target_ip LIKE ?
                   OR scan_type LIKE ?
                   OR created_at LIKE ?
                ORDER BY id DESC;
                """,
                (like_term, like_term, like_term, like_term, like_term),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT
                    id,
                    scan_uid,
                    target_input,
                    target_ip,
                    scan_type,
                    port_range,
                    total_ports,
                    open_ports,
                    closed_ports,
                    inconclusive_ports,
                    duration_seconds,
                    created_at
                FROM scans
                ORDER BY id DESC;
                """
            ).fetchall()

        return [dict(row) for row in rows]


def get_scan_by_id(db_path: str, scan_id: int) -> Optional[Dict[str, Any]]:
    """Retrieve a single scan record and all its port results by numeric Scan ID."""
    with get_connection(db_path) as conn:
        scan_row = conn.execute(
            """
            SELECT
                id,
                scan_uid,
                target_input,
                target_ip,
                scan_type,
                port_range,
                total_ports,
                open_ports,
                closed_ports,
                inconclusive_ports,
                duration_seconds,
                created_at
            FROM scans
            WHERE id = ?;
            """,
            (scan_id,),
        ).fetchone()

        if scan_row is None:
            return None

        result_rows = conn.execute(
            """
            SELECT
                serial_number,
                port,
                protocol,
                service,
                status,
                detail,
                risk_info
            FROM scan_results
            WHERE scan_id = ?
            ORDER BY port ASC;
            """,
            (scan_id,),
        ).fetchall()

        record = dict(scan_row)
        record["results"] = [dict(r) for r in result_rows]
        return record


def delete_scan(db_path: str, scan_id: int) -> bool:
    """Delete a scan record (and its cascaded port results). Returns True if deleted."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id = ?;", (scan_id,))
        conn.commit()
        return cursor.rowcount > 0


def get_dashboard_stats(db_path: str) -> Dict[str, Any]:
    """
    Calculate real-time dashboard statistics directly from stored scan records.
    Never returns hardcoded statistics.
    """
    with get_connection(db_path) as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(open_ports), 0) AS total_open_ports,
                COALESCE(SUM(closed_ports), 0) AS total_closed_ports,
                COALESCE(SUM(inconclusive_ports), 0) AS total_inconclusive_ports
            FROM scans;
            """
        ).fetchone()

        last_scan = conn.execute(
            """
            SELECT
                id,
                target_input,
                target_ip,
                scan_type,
                created_at
            FROM scans
            ORDER BY id DESC
            LIMIT 1;
            """
        ).fetchone()

        recent_rows = conn.execute(
            """
            SELECT
                id,
                target_input,
                target_ip,
                scan_type,
                port_range,
                total_ports,
                open_ports,
                closed_ports,
                inconclusive_ports,
                duration_seconds,
                created_at
            FROM scans
            ORDER BY id DESC
            LIMIT 5;
            """
        ).fetchall()

        return {
            "total_scans": int(agg["total_scans"]),
            "total_open_ports": int(agg["total_open_ports"]),
            "total_closed_ports": int(agg["total_closed_ports"]),
            "total_inconclusive_ports": int(agg["total_inconclusive_ports"]),
            "last_scanned_target": (
                f"{last_scan['target_input']} ({last_scan['target_ip']})"
                if last_scan
                else "No scans yet"
            ),
            "last_scan_datetime": last_scan["created_at"] if last_scan else "—",
            "recent_scans": [dict(r) for r in recent_rows],
        }
