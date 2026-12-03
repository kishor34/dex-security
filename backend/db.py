"""
db.py
────────────────────────────────────────────────────────────────────────
PostgreSQL Persistence Engine for Standalone Security Studio.
Stores Security audit sessions, execution manifests, vulnerability findings,
live DevOps terminal logs, and surgical auto-fix patches in PostgreSQL (`dex_security_studio`).
Includes resilient SQLite fallback if PostgreSQL is unavailable.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BACKEND_DIR = Path(__file__).resolve().parent
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://postgres:postgresql@localhost:5432/dex_security_studio"
)

# Detect if Postgres is available
_is_postgres = False
try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    _has_psycopg2 = True
except ImportError:
    _has_psycopg2 = False

import sqlite3


class SecurityDatabaseManager:
    """Manages PostgreSQL connection pool and resilient SQLite fallback for Security Studio."""

    def __init__(self, dsn: str = DATABASE_URL):
        self.dsn = dsn
        self.is_postgres = False
        self.sqlite_path = BACKEND_DIR / "security_studio_fallback.db"
        self._test_connection_and_init()

    def _get_pg_conn(self):
        return psycopg2.connect(self.dsn)

    def _get_sqlite_conn(self):
        conn = sqlite3.connect(str(self.sqlite_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _test_connection_and_init(self):
        if _has_psycopg2 and self.dsn.startswith(("postgresql://", "postgres://")):
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT 1;")
                    self.is_postgres = True
                    print(f"[Security DB] Successfully connected to PostgreSQL: {self.dsn.split('@')[-1]}")
            except Exception as e:
                self.is_postgres = False
                print(f"[Security DB] Notice: PostgreSQL unavailable ({e}). Using SQLite fallback: {self.sqlite_path.name}")
        else:
            self.is_postgres = False

        self._init_tables()

    def _init_tables(self):
        if self.is_postgres:
            create_sessions_sql = """
            CREATE TABLE IF NOT EXISTS security_sessions (
                session_id VARCHAR(128) PRIMARY KEY,
                source_type VARCHAR(64) NOT NULL,
                project_id INT,
                project_name VARCHAR(256),
                app_url TEXT,
                backend_url TEXT,
                status VARCHAR(64) DEFAULT 'created',
                progress FLOAT DEFAULT 0.0,
                verdict VARCHAR(64) DEFAULT 'PENDING',
                score FLOAT DEFAULT 0.0,
                grade VARCHAR(8) DEFAULT 'A',
                quality_gate VARCHAR(32) DEFAULT 'PASS',
                scan_mode VARCHAR(32) DEFAULT 'quick',
                results_json TEXT,
                report_markdown TEXT,
                code_dir TEXT,
                created_by VARCHAR(256),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_sec_sessions_created_by ON security_sessions(created_by);
            CREATE INDEX IF NOT EXISTS idx_sec_sessions_created_at ON security_sessions(created_at DESC);

            CREATE TABLE IF NOT EXISTS security_logs (
                id SERIAL PRIMARY KEY,
                session_id VARCHAR(128) NOT NULL,
                log_level VARCHAR(32) DEFAULT 'INFO',
                message TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_sec_logs_session ON security_logs(session_id);
            """
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute(create_sessions_sql)
                    conn.commit()
            except Exception as e:
                print(f"[Security DB] Warning initializing PostgreSQL tables: {e}")
        else:
            create_sessions_sqlite = """
            CREATE TABLE IF NOT EXISTS security_sessions (
                session_id TEXT PRIMARY KEY,
                source_type TEXT NOT NULL,
                project_id INTEGER,
                project_name TEXT,
                app_url TEXT,
                backend_url TEXT,
                status TEXT DEFAULT 'created',
                progress REAL DEFAULT 0.0,
                verdict TEXT DEFAULT 'PENDING',
                score REAL DEFAULT 0.0,
                grade TEXT DEFAULT 'A',
                quality_gate TEXT DEFAULT 'PASS',
                scan_mode TEXT DEFAULT 'quick',
                results_json TEXT,
                report_markdown TEXT,
                code_dir TEXT,
                created_by TEXT,
                created_at TEXT,
                updated_at TEXT
            );

            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                log_level TEXT DEFAULT 'INFO',
                message TEXT NOT NULL,
                created_at TEXT
            );
            """
            try:
                with self._get_sqlite_conn() as conn:
                    conn.executescript(create_sessions_sqlite)
                    conn.commit()
            except Exception as e:
                print(f"[Security DB] Warning initializing SQLite tables: {e}")

    # ── Session Operations ────────────────────────────────────────────────────
    def save_session(self, session: Dict[str, Any]) -> bool:
        sid = session.get("session_id")
        if not sid:
            return False

        results_str = json.dumps(session.get("results") or {})
        now_str = datetime.utcnow().isoformat()

        if self.is_postgres:
            sql = """
            INSERT INTO security_sessions (
                session_id, source_type, project_id, project_name,
                app_url, backend_url, status, progress, verdict, score, grade, quality_gate,
                scan_mode, results_json, report_markdown, code_dir, created_by, created_at, updated_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (session_id) DO UPDATE SET
                status = EXCLUDED.status,
                progress = EXCLUDED.progress,
                verdict = EXCLUDED.verdict,
                score = EXCLUDED.score,
                grade = EXCLUDED.grade,
                quality_gate = EXCLUDED.quality_gate,
                results_json = EXCLUDED.results_json,
                report_markdown = EXCLUDED.report_markdown,
                updated_at = EXCLUDED.updated_at;
            """
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            sql,
                            (
                                sid,
                                session.get("source_type", "dex_project"),
                                session.get("project_id"),
                                session.get("project_name"),
                                session.get("app_url"),
                                session.get("backend_url"),
                                session.get("status", "created"),
                                float(session.get("progress", 0.0)),
                                session.get("verdict", "PENDING"),
                                float(session.get("score", 0.0)),
                                session.get("grade", "A"),
                                session.get("quality_gate", "PASS"),
                                session.get("scan_mode", "quick"),
                                results_str,
                                session.get("report_markdown", ""),
                                session.get("code_dir", ""),
                                session.get("created_by", "system"),
                                session.get("created_at") or now_str,
                                now_str,
                            )
                        )
                    conn.commit()
                return True
            except Exception as e:
                print(f"[Security DB] PG save_session error: {e}")
                return False
        else:
            sql = """
            INSERT OR REPLACE INTO security_sessions (
                session_id, source_type, project_id, project_name,
                app_url, backend_url, status, progress, verdict, score, grade, quality_gate,
                scan_mode, results_json, report_markdown, code_dir, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
            try:
                with self._get_sqlite_conn() as conn:
                    conn.execute(
                        sql,
                        (
                            sid,
                            session.get("source_type", "dex_project"),
                            session.get("project_id"),
                            session.get("project_name"),
                            session.get("app_url"),
                            session.get("backend_url"),
                            session.get("status", "created"),
                            float(session.get("progress", 0.0)),
                            session.get("verdict", "PENDING"),
                            float(session.get("score", 0.0)),
                            session.get("grade", "A"),
                            session.get("quality_gate", "PASS"),
                            session.get("scan_mode", "quick"),
                            results_str,
                            session.get("report_markdown", ""),
                            session.get("code_dir", ""),
                            session.get("created_by", "system"),
                            session.get("created_at") or now_str,
                            now_str,
                        )
                    )
                    conn.commit()
                return True
            except Exception as e:
                print(f"[Security DB] SQLite save_session error: {e}")
                return False

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        if self.is_postgres:
            sql = "SELECT * FROM security_sessions WHERE session_id = %s;"
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(sql, (session_id,))
                        row = cur.fetchone()
                        if row:
                            out = dict(row)
                            if out.get("results_json"):
                                try:
                                    out["results"] = json.loads(out["results_json"])
                                except Exception:
                                    out["results"] = {}
                            return out
            except Exception as e:
                print(f"[Security DB] PG get_session error: {e}")
        else:
            sql = "SELECT * FROM security_sessions WHERE session_id = ?;"
            try:
                with self._get_sqlite_conn() as conn:
                    cur = conn.cursor()
                    cur.execute(sql, (session_id,))
                    row = cur.fetchone()
                    if row:
                        out = dict(row)
                        if out.get("results_json"):
                            try:
                                out["results"] = json.loads(out["results_json"])
                            except Exception:
                                out["results"] = {}
                        return out
            except Exception as e:
                print(f"[Security DB] SQLite get_session error: {e}")
        return None

    def list_sessions(
        self,
        created_by: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        q: str = "",
        status_filter: str = "all"
    ) -> List[Dict[str, Any]]:
        conditions = []
        params: List[Any] = []

        if created_by:
            conditions.append("LOWER(created_by) = LOWER(%s)" if self.is_postgres else "LOWER(created_by) = LOWER(?)")
            params.append(created_by)

        if q:
            term = f"%{q.strip().lower()}%"
            c_str = "(LOWER(project_name) LIKE %s OR LOWER(session_id) LIKE %s)" if self.is_postgres else "(LOWER(project_name) LIKE ? OR LOWER(session_id) LIKE ?)"
            conditions.append(c_str)
            params.extend([term, term])

        if status_filter != "all":
            conditions.append("status = %s" if self.is_postgres else "status = ?")
            params.append(status_filter)

        where_clause = " WHERE " + " AND ".join(conditions) if conditions else ""
        order_clause = " ORDER BY created_at DESC LIMIT %s OFFSET %s" if self.is_postgres else " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        sql = f"SELECT session_id, source_type, project_id, project_name, app_url, backend_url, status, progress, verdict, score, grade, quality_gate, scan_mode, created_by, created_at, updated_at FROM security_sessions{where_clause}{order_clause};"

        out_list = []
        if self.is_postgres:
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(sql, tuple(params))
                        rows = cur.fetchall()
                        out_list = [dict(r) for r in rows]
            except Exception as e:
                print(f"[Security DB] PG list_sessions error: {e}")
        else:
            try:
                with self._get_sqlite_conn() as conn:
                    cur = conn.cursor()
                    cur.execute(sql, tuple(params))
                    rows = cur.fetchall()
                    out_list = [dict(r) for r in rows]
            except Exception as e:
                print(f"[Security DB] SQLite list_sessions error: {e}")

        return out_list

    def delete_session(self, session_id: str) -> bool:
        if self.is_postgres:
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute("DELETE FROM security_sessions WHERE session_id = %s;", (session_id,))
                        cur.execute("DELETE FROM security_logs WHERE session_id = %s;", (session_id,))
                    conn.commit()
                return True
            except Exception as e:
                print(f"[Security DB] PG delete_session error: {e}")
                return False
        else:
            try:
                with self._get_sqlite_conn() as conn:
                    conn.execute("DELETE FROM security_sessions WHERE session_id = ?;", (session_id,))
                    conn.execute("DELETE FROM security_logs WHERE session_id = ?;", (session_id,))
                    conn.commit()
                return True
            except Exception as e:
                print(f"[Security DB] SQLite delete_session error: {e}")
                return False

    def delete_batch_sessions(self, session_ids: List[str]) -> int:
        if not session_ids:
            return 0
        deleted = 0
        for sid in session_ids:
            if self.delete_session(sid):
                deleted += 1
        return deleted

    # ── Logs Operations ───────────────────────────────────────────────────────
    def append_log(self, session_id: str, message: str, log_level: str = "INFO") -> None:
        now_str = datetime.utcnow().isoformat()
        if self.is_postgres:
            sql = "INSERT INTO security_logs (session_id, log_level, message, created_at) VALUES (%s, %s, %s, %s);"
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute(sql, (session_id, log_level, message, now_str))
                    conn.commit()
            except Exception:
                pass
        else:
            sql = "INSERT INTO security_logs (session_id, log_level, message, created_at) VALUES (?, ?, ?, ?);"
            try:
                with self._get_sqlite_conn() as conn:
                    conn.execute(sql, (session_id, log_level, message, now_str))
                    conn.commit()
            except Exception:
                pass

    def get_logs(self, session_id: str, limit: int = 500) -> List[Dict[str, Any]]:
        sql = "SELECT id, log_level, message, created_at FROM security_logs WHERE session_id = %s ORDER BY id ASC LIMIT %s;" if self.is_postgres else "SELECT id, log_level, message, created_at FROM security_logs WHERE session_id = ? ORDER BY id ASC LIMIT ?;"
        out = []
        if self.is_postgres:
            try:
                with self._get_pg_conn() as conn:
                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(sql, (session_id, limit))
                        out = [dict(r) for r in cur.fetchall()]
            except Exception:
                pass
        else:
            try:
                with self._get_sqlite_conn() as conn:
                    cur = conn.cursor()
                    cur.execute(sql, (session_id, limit))
                    out = [dict(r) for r in cur.fetchall()]
            except Exception:
                pass
        return out


db = SecurityDatabaseManager()
