from __future__ import annotations

import hmac
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .crypto import KeyRing, Secrets, unwrap_key
from .protocol import Denied, Problem

SCHEMA_VERSION = 2
MAX_UNIX_TIME = 253402300799
MIGRATED_COLUMNS = (
    "staff", "member", "terminal", "staff_session", "member_session", "challenge", "permit",
)


@dataclass(frozen=True)
class Transaction:
    connection: sqlite3.Connection
    now: int
    secrets: KeyRing

    def execute(self, sql: str, values: tuple = ()) -> sqlite3.Cursor:
        return self.connection.execute(sql, values)

    def one(self, sql: str, values: tuple = ()) -> sqlite3.Row | None:
        return self.execute(sql, values).fetchone()

    def rows(self, sql: str, values: tuple = ()) -> list[sqlite3.Row]:
        return self.execute(sql, values).fetchall()


class Store:
    def __init__(self, path: Path, secrets: Secrets, clock=time.time):
        self.path = Path(path)
        self.secrets = secrets
        self.clock = clock

    def connection(self, *, create: bool = False) -> sqlite3.Connection:
        location = self.path.resolve().as_uri() + ("?mode=rwc" if create else "?mode=rw")
        db = sqlite3.connect(location, uri=True, isolation_level=None, timeout=3)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA synchronous = FULL")
        except BaseException:
            db.close()
            raise
        return db

    def initialize(self) -> None:
        db = self.connection(create=True)
        try:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, SCHEMA_VERSION):
                raise RuntimeError("数据库结构版本不受支持")
            db.execute("PRAGMA journal_mode = WAL")
            schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
            db.executescript("BEGIN IMMEDIATE;\n" + schema)
            if version == 1:
                self._migrate_v1(db)
            proof = self.secrets.index("database", "lessonpass-v1")
            db.execute("INSERT OR IGNORE INTO service_settings VALUES ('key_check', ?)", (proof,))
            self._check_key(db)
            db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            db.commit()
        finally:
            db.close()

    def _migrate_v1(self, db: sqlite3.Connection) -> None:
        for table in MIGRATED_COLUMNS:
            columns = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
            if "key_epoch" not in columns:
                db.execute(f"ALTER TABLE {table} ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 1")

    def _check_key(self, db: sqlite3.Connection) -> None:
        stored = {
            row[0]: row[1]
            for row in db.execute(
                "SELECT setting, value FROM service_settings "
                "WHERE setting IN ('key_check', 'key_check_next')"
            )
        }
        presented = self.secrets.index("database", "lessonpass-v1")
        if not any(hmac.compare_digest(presented, proof) for proof in stored.values()):
            raise RuntimeError("密钥与现有数据库不匹配")

    def key_ring(self, db: sqlite3.Connection) -> KeyRing:
        """按数据库中的轮换状态构造当前可用的密钥环。"""
        rotation = db.execute(
            "SELECT * FROM key_rotation ORDER BY prepared_at DESC, rotation_id DESC LIMIT 1"
        ).fetchone()
        if rotation is None or rotation["state"] == "closed":
            generation = rotation["generation"] if rotation is not None and rotation["state"] == "closed" else 1
            return KeyRing(self.secrets, generation)
        proofs = {
            row[0]: row[1]
            for row in db.execute(
                "SELECT setting, value FROM service_settings "
                "WHERE setting IN ('key_check', 'key_check_next')"
            )
        }
        current_proof = self.secrets.index("database", "lessonpass-v1")
        if rotation["state"] == "prepared":
            if not hmac.compare_digest(current_proof, proofs.get("key_check", "")):
                raise RuntimeError("预备阶段仍需使用旧服务密钥，新密钥在生效后才可启用")
            return KeyRing(self.secrets, rotation["generation"] - 1)
        is_new_file = hmac.compare_digest(current_proof, proofs.get("key_check_next", ""))
        if is_new_file:
            previous = unwrap_key(
                self.secrets.material, rotation["rotation_id"], rotation["wrapped_previous"],
            )
            return KeyRing(self.secrets, rotation["generation"], Secrets(previous))
        if not hmac.compare_digest(current_proof, proofs.get("key_check", "")):
            raise RuntimeError("密钥与现有数据库不匹配")
        next_material = unwrap_key(
            self.secrets.material, rotation["rotation_id"], rotation["wrapped_next"],
        )
        return KeyRing(Secrets(next_material), rotation["generation"], self.secrets)

    def _time(self, db: sqlite3.Connection) -> int:
        current = int(self.clock())
        if not 0 <= current <= MAX_UNIX_TIME:
            raise RuntimeError("系统时钟超出支持范围")
        previous = db.execute("SELECT value FROM service_settings WHERE setting='clock_floor'").fetchone()
        if previous is not None and int(previous["value"]) >= current:
            return int(previous["value"])
        db.execute(
            "INSERT INTO service_settings VALUES ('clock_floor', ?) "
            "ON CONFLICT(setting) DO UPDATE SET value=excluded.value",
            (str(current),),
        )
        return current

    @contextmanager
    def transaction(self):
        db = self.connection()
        try:
            if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                raise RuntimeError("数据库尚未初始化或版本不受支持")
            db.execute("BEGIN IMMEDIATE")
            self._check_key(db)
            ring = self.key_ring(db)
            now = self._time(db)
            try:
                yield Transaction(db, now, ring)
            except Denied:
                db.commit()
                raise
            db.commit()
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", 0) & 0xFF in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                raise Problem(503, "store_busy", "服务正在办理其他请求，请重试") from None
            raise
        finally:
            db.close()
