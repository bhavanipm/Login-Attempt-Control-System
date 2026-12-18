 Login Attempt Control System

Defends against brute-force and credential-stuffing attacks by combining:
  1. Failed-login counters tracked per USERNAME (persisted in SQLite)
  2. Progressive delay (1s, 2s, 4s, 8s) between failed attempts
  3. 15-minute account lockout after 5 consecutive failures
  4. Per-IP sliding-window throttling (catches one source spraying many accounts)
  5. A JSON-lines audit log of every security-relevant event

Design notes (good interview talking points):
  * Unknown usernames are tracked and behave identically to real ones, so the
    system cannot be used for username enumeration.
  * A dummy password hash is computed for unknown users to equalise timing.
  * Passwords are stored with scrypt + per-user salt; compared in constant time.
  * The clock is injectable, so tests can simulate hours in milliseconds.
  * Locked accounts are rejected BEFORE password verification, so an attacker
    gets no signal about whether a guess was correct during a lockout.
"""

import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Callable, Optional


class Status(Enum):
    SUCCESS = "SUCCESS"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"
    DELAYED = "DELAYED"            # too soon after last failure (progressive delay)
    LOCKED = "LOCKED"              # account locked out
    IP_BLOCKED = "IP_BLOCKED"      # source IP temporarily blocked


@dataclass(frozen=True)
class Config:
    max_failures: int = 5              # consecutive failures before lockout
    lockout_seconds: int = 15 * 60     # 15-minute lockout
    base_delay: float = 1.0            # delay after failure n = base * 2^(n-1)
    ip_max_failures: int = 20          # failures from one IP within window...
    ip_window_seconds: int = 15 * 60   # ...inside this window...
    ip_block_seconds: int = 15 * 60    # ...triggers an IP block of this length


@dataclass(frozen=True)
class AuthResult:
    status: Status
    retry_after: float = 0.0           # seconds the client must wait

    @property
    def ok(self) -> bool:
        return self.status is Status.SUCCESS

    @property
    def message(self) -> str:
        # Deliberately generic: never reveal whether the username exists.
        return {
            Status.SUCCESS: "Login successful.",
            Status.INVALID_CREDENTIALS: "Invalid username or password.",
            Status.DELAYED: f"Too many attempts. Retry in {self.retry_after:.0f}s.",
            Status.LOCKED: f"Account temporarily locked. Retry in {self.retry_after:.0f}s.",
            Status.IP_BLOCKED: f"Too many requests from your address. Retry in {self.retry_after:.0f}s.",
        }[self.status]


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


class LoginGuard:
    def __init__(
        self,
        db_path: str = ":memory:",
        config: Config = Config(),
        clock: Callable[[], float] = time.time,
        audit_path: Optional[str] = None,
    ):
        self.cfg = config
        self.clock = clock
        self.audit_path = audit_path
        self._lock = threading.Lock()  # serialise state changes (prevents race-condition bypass)
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, salt BLOB NOT NULL, pw_hash BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS attempts (
                username TEXT PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                next_allowed REAL NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS ip_failures (ip TEXT NOT NULL, ts REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_ipf ON ip_failures(ip, ts);
            CREATE TABLE IF NOT EXISTS ip_blocks (ip TEXT PRIMARY KEY, blocked_until REAL NOT NULL);
            """
        )
        self._dummy_salt = os.urandom(16)
        self._dummy_hash = _hash_password("dummy-password", self._dummy_salt)

    # ------------------------------------------------------------------ users
    def register(self, username: str, password: str) -> None:
        salt = os.urandom(16)
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO users VALUES (?,?,?)",
                (username, salt, _hash_password(password, salt)),
            )
            self._db.commit()

    # ------------------------------------------------------------------ audit
    def _audit(self, event: str, level: str = "INFO", **fields) -> None:
        record = {
            "ts": datetime.fromtimestamp(self.clock(), tz=timezone.utc).isoformat(),
            "level": level,
            "event": event,
            **fields,
        }
        if self.audit_path:
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")

    # ------------------------------------------------------------------ login
    def login(self, username: str, password: str, ip: str) -> AuthResult:
        with self._lock:
            now = self.clock()

            # 1. IP-level block (checked first; cheapest rejection)
            row = self._db.execute(
                "SELECT blocked_until FROM ip_blocks WHERE ip=?", (ip,)
            ).fetchone()
            if row and row[0] > now:
                self._audit("IP_BLOCKED_ATTEMPT", "WARNING", username=username, ip=ip,
                            retry_after=round(row[0] - now, 1))
                return AuthResult(Status.IP_BLOCKED, row[0] - now)

            # 2. Account state (tracked even for unknown usernames -> no enumeration)
            self._db.execute("INSERT OR IGNORE INTO attempts (username) VALUES (?)", (username,))
            failures, next_allowed, locked_until = self._db.execute(
                "SELECT failures, next_allowed, locked_until FROM attempts WHERE username=?",
                (username,),
            ).fetchone()

            if locked_until > now:
                self._audit("LOCKED_ATTEMPT_BLOCKED", "WARNING", username=username, ip=ip,
                            retry_after=round(locked_until - now, 1))
                return AuthResult(Status.LOCKED, locked_until - now)

            if locked_until and locked_until <= now:
                # Lockout served -> clean slate
                self._audit("LOCKOUT_EXPIRED", username=username)
                failures, next_allowed = 0, 0
                self._db.execute(
                    "UPDATE attempts SET failures=0, next_allowed=0, locked_until=0 WHERE username=?",
                    (username,),
                )

            # 3. Progressive delay
            if next_allowed > now:
                self._audit("RATE_LIMITED", username=username, ip=ip,
                            retry_after=round(next_allowed - now, 1))
                return AuthResult(Status.DELAYED, next_allowed - now)

            # 4. Verify credentials (constant-time; dummy hash for unknown users)
            user = self._db.execute(
                "SELECT salt, pw_hash FROM users WHERE username=?", (username,)
            ).fetchone()
            salt, expected = (user if user else (self._dummy_salt, self._dummy_hash))
            candidate = _hash_password(password, salt)
            valid = hmac.compare_digest(candidate, expected) and user is not None

            if valid:
                self._db.execute(
                    "UPDATE attempts SET failures=0, next_allowed=0, locked_until=0 WHERE username=?",
                    (username,),
                )
                self._db.commit()
                self._audit("LOGIN_SUCCESS", username=username, ip=ip)
                return AuthResult(Status.SUCCESS)

            # 5. Failure path
            failures += 1
            self._db.execute("INSERT INTO ip_failures VALUES (?,?)", (ip, now))
            result = self._register_failure(username, ip, failures, now)
            self._check_ip_threshold(ip, now)
            self._db.commit()
            return result

    # --------------------------------------------------------------- internals
    def _register_failure(self, username, ip, failures, now) -> AuthResult:
        if failures >= self.cfg.max_failures:
            until = now + self.cfg.lockout_seconds
            self._db.execute(
                "UPDATE attempts SET failures=?, locked_until=?, next_allowed=0 WHERE username=?",
                (failures, until, username),
            )
            self._audit("ACCOUNT_LOCKED", "CRITICAL", username=username, ip=ip,
                        consecutive_failures=failures,
                        lockout_seconds=self.cfg.lockout_seconds)
            return AuthResult(Status.LOCKED, self.cfg.lockout_seconds)

        delay = self.cfg.base_delay * (2 ** (failures - 1))
        self._db.execute(
            "UPDATE attempts SET failures=?, next_allowed=? WHERE username=?",
            (failures, now + delay, username),
        )
        self._audit("LOGIN_FAILED", "WARNING", username=username, ip=ip,
                    consecutive_failures=failures, next_delay=delay)
        return AuthResult(Status.INVALID_CREDENTIALS, delay)

    def _check_ip_threshold(self, ip: str, now: float) -> None:
        window_start = now - self.cfg.ip_window_seconds
        self._db.execute("DELETE FROM ip_failures WHERE ts < ?", (window_start,))
        (count,) = self._db.execute(
            "SELECT COUNT(*) FROM ip_failures WHERE ip=? AND ts>=?", (ip, window_start)
        ).fetchone()
        if count >= self.cfg.ip_max_failures:
            self._db.execute(
                "INSERT OR REPLACE INTO ip_blocks VALUES (?,?)",
                (ip, now + self.cfg.ip_block_seconds),
            )
            self._db.execute("DELETE FROM ip_failures WHERE ip=?", (ip,))
            self._audit("IP_BLOCKED", "CRITICAL", ip=ip, failures_in_window=count,
                        block_seconds=self.cfg.ip_block_seconds)
