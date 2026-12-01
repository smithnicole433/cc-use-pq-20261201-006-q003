"""服务密钥的分阶段轮换：预备、生效、查看剩余凭据与关闭旧密钥。

轮换状态保存在 key_rotation 表中，服务重启后仍按同一窗口继续。窗口内
KeyRing 同时持有新旧两代密钥：新凭据全部由新密钥保护，旧凭据仅用于核验，
并在人员正常核验时迁移到新密钥。
"""
from __future__ import annotations

import secrets
import sqlite3

from . import audit, crypto, desk
from .protocol import conflict, invalid
from .sessions import StaffActor
from .storage import Transaction

MIN_WINDOW = 60
MAX_WINDOW = 90 * 24 * 3600
RETIRING_REASON = "service_key_retired"
LEGACY_SEAT_LIMIT = 100


def current(tx: Transaction) -> sqlite3.Row | None:
    return tx.one(
        "SELECT * FROM key_rotation ORDER BY prepared_at DESC, rotation_id DESC LIMIT 1"
    )


def require_owner(actor: StaffActor) -> None:
    actor.require_owner()


def _conflict_if_open(rotation: sqlite3.Row | None, allowed: tuple[str, ...]) -> None:
    if rotation is not None and rotation["state"] in allowed:
        labels = {"prepared": "预备", "active": "生效"}
        raise conflict("rotation_in_progress", f"已有处于{labels[rotation['state']]}阶段的轮换窗口")


def prepare(tx: Transaction, actor: StaffActor) -> dict:
    """生成并返回新一代密钥；窗口生效前一切凭据处理保持原样。"""
    require_owner(actor)
    rotation = current(tx)
    _conflict_if_open(rotation, ("prepared", "active"))
    prior_generation = rotation["generation"] if rotation is not None and rotation["state"] == "closed" else 1
    rotation_id = crypto.random_id()
    new_material = secrets.token_bytes(crypto.PEPPER_BYTES)
    wrapped = crypto.wrap_key(tx.secrets.current.material, rotation_id, new_material)
    new_proof = crypto.Secrets(new_material).index("database", "lessonpass-v1")
    tx.execute(
        "INSERT INTO key_rotation(rotation_id, state, generation, prepared_at, wrapped_next, prepared_by) "
        "VALUES (?, 'prepared', ?, ?, ?, ?)",
        (rotation_id, prior_generation + 1, tx.now, wrapped, actor.username),
    )
    tx.execute(
        "INSERT INTO service_settings VALUES ('key_check_next', ?) "
        "ON CONFLICT(setting) DO UPDATE SET value=excluded.value",
        (new_proof,),
    )
    audit.record(
        tx, "key_rotation_prepared", actor=actor.username, subject=rotation_id,
        detail={"generation": prior_generation + 1},
    )
    return {
        "rotation_id": rotation_id,
        "state": "prepared",
        "generation": prior_generation + 1,
        "prepared_at": tx.now,
        "service_key": new_material.hex(),
    }


def activate(tx: Transaction, actor: StaffActor, *, window_seconds: int) -> dict:
    """确认生效：此后新凭据只用新密钥，并开始计算全局窗口截止时间。"""
    require_owner(actor)
    if not MIN_WINDOW <= window_seconds <= MAX_WINDOW:
        raise invalid(f"窗口长度需要在 {MIN_WINDOW} 至 {MAX_WINDOW} 秒之间")
    rotation = current(tx)
    if rotation is None or rotation["state"] != "prepared":
        raise conflict("rotation_not_prepared", "请先完成轮换预备")
    ring = tx.secrets
    old_material = ring.current.material
    new_material = crypto.unwrap_key(old_material, rotation["rotation_id"], rotation["wrapped_next"])
    wrapped_previous = crypto.wrap_key(new_material, rotation["rotation_id"], old_material)
    deadline = tx.now + window_seconds
    tx.execute(
        "UPDATE key_rotation SET state='active', window_seconds=?, activated_at=?, deadline=?, "
        "wrapped_previous=?, activated_by=? WHERE rotation_id=?",
        (window_seconds, tx.now, deadline, wrapped_previous, actor.username, rotation["rotation_id"]),
    )
    tx.execute(
        "UPDATE service_settings SET value=? WHERE setting='key_check_next'",
        (crypto.Secrets(new_material).index("database", "lessonpass-v1"),),
    )
    audit.record(
        tx, "key_rotation_activated", actor=actor.username, subject=rotation["rotation_id"],
        detail={"generation": rotation["generation"], "deadline": deadline, "window_seconds": window_seconds},
    )
    return view(tx, actor)


def _legacy_generation(tx: Transaction) -> int | None:
    legacy = tx.secrets.legacy
    return tx.secrets.generation - 1 if legacy is not None else None


def status(tx: Transaction, actor: StaffActor) -> dict:
    require_owner(actor)
    return view(tx, actor)


def view(tx: Transaction, actor: StaffActor) -> dict:
    rotation = current(tx)
    if rotation is None:
        return {
            "state": "not_started",
            "generation": tx.secrets.generation,
            "sampled_at": tx.now,
            "remaining": _empty_remaining(),
        }
    result = {
        "rotation_id": rotation["rotation_id"],
        "state": rotation["state"],
        "generation": rotation["generation"],
        "prepared_at": rotation["prepared_at"],
        "prepared_by": rotation["prepared_by"],
        "activated_at": rotation["activated_at"],
        "deadline": rotation["deadline"],
        "closed_at": rotation["closed_at"],
        "sampled_at": tx.now,
    }
    if rotation["state"] == "active":
        result["seconds_remaining"] = max(0, rotation["deadline"] - tx.now)
    result["remaining"] = remaining_credentials(tx, rotation)
    return result


def _empty_remaining() -> dict:
    return {
        "key_epoch": None,
        "member_pins": 0,
        "staff_passwords": 0,
        "active_terminals": 0,
        "open_permits": 0,
        "live_seats": 0,
        "live_staff_sessions": 0,
        "live_challenges": 0,
        "legacy_seats": [],
        "terminals": [],
    }


def remaining_credentials(tx: Transaction, rotation: sqlite3.Row) -> dict:
    if rotation["state"] == "closed":
        return _empty_remaining()
    legacy_epoch = rotation["generation"] - 1
    counts = {
        "member_pins": tx.one(
            "SELECT count(*) AS n FROM member WHERE key_epoch=? AND pin IS NOT NULL", (legacy_epoch,)
        )["n"],
        "staff_passwords": tx.one(
            "SELECT count(*) AS n FROM staff WHERE key_epoch=?", (legacy_epoch,)
        )["n"],
        "active_terminals": tx.one(
            "SELECT count(*) AS n FROM terminal WHERE key_epoch=? AND enabled=1", (legacy_epoch,)
        )["n"],
        "open_permits": tx.one(
            "SELECT count(*) AS n FROM permit WHERE key_epoch=? AND state IN ('submitted','approved')",
            (legacy_epoch,),
        )["n"],
        "live_seats": tx.one(
            "SELECT count(*) AS n FROM member_session WHERE key_epoch=? AND ended_at IS NULL", (legacy_epoch,)
        )["n"],
        "live_staff_sessions": tx.one(
            "SELECT count(*) AS n FROM staff_session WHERE key_epoch=? AND ended_at IS NULL", (legacy_epoch,)
        )["n"],
        "live_challenges": tx.one(
            "SELECT count(*) AS n FROM challenge WHERE key_epoch=? AND ended_at IS NULL", (legacy_epoch,)
        )["n"],
    }
    seats = tx.rows(
        "SELECT member_id, terminal_id, site, expires_at, last_seen FROM member_session "
        "WHERE key_epoch=? AND ended_at IS NULL ORDER BY expires_at, terminal_id LIMIT ?",
        (legacy_epoch, LEGACY_SEAT_LIMIT),
    )
    terminals = tx.rows(
        "SELECT terminal_id, site, label, revision FROM terminal "
        "WHERE key_epoch=? AND enabled=1 ORDER BY site, terminal_id",
        (legacy_epoch,),
    )
    return {
        "key_epoch": legacy_epoch,
        **counts,
        "legacy_seats": [dict(row) for row in seats],
        "terminals": [dict(row) for row in terminals],
    }


def close(tx: Transaction, actor: StaffActor) -> dict:
    """窗口截止后关闭旧密钥：旧凭据一律失效，未迁移部分交回现场流程。"""
    require_owner(actor)
    rotation = current(tx)
    if rotation is None or rotation["state"] != "active":
        raise conflict("rotation_not_active", "当前没有可以关闭的生效窗口")
    if tx.now < rotation["deadline"]:
        raise conflict("rotation_window_open", "窗口尚未截止，不能提前关闭旧密钥")
    legacy_epoch = _legacy_generation(tx)
    if legacy_epoch is None:
        raise RuntimeError("缺少待关闭的旧密钥")
    legacy_seats = tx.rows(
        "UPDATE member_session SET ended_at=?, end_reason=? WHERE ended_at IS NULL AND key_epoch=? "
        "RETURNING member_id, site, terminal_id",
        (tx.now, RETIRING_REASON, legacy_epoch),
    )
    for closed in sorted(legacy_seats, key=lambda row: row["terminal_id"]):
        audit.record(
            tx, "member_session_ended", actor="system", subject=closed["member_id"],
            site=closed["site"], detail={"reason": RETIRING_REASON, "terminal_id": closed["terminal_id"]},
        )
    ended_seats = len(legacy_seats)
    tx.execute(
        "UPDATE challenge SET ended_at=? WHERE ended_at IS NULL AND key_epoch=?",
        (tx.now, legacy_epoch),
    )
    staff_rows = tx.rows(
        "SELECT DISTINCT username FROM staff_session WHERE ended_at IS NULL AND key_epoch=?",
        (legacy_epoch,),
    )
    for row in staff_rows:
        ended = tx.execute(
            "UPDATE staff_session SET ended_at=?, end_reason=? "
            "WHERE ended_at IS NULL AND username=? AND key_epoch=?",
            (tx.now, RETIRING_REASON, row["username"], legacy_epoch),
        ).rowcount
        if ended:
            audit.record(
                tx, "staff_sessions_ended", actor="system", subject=row["username"],
                detail={"reason": RETIRING_REASON, "count": ended},
            )
    permits = tx.rows(
        "SELECT * FROM permit WHERE key_epoch=? AND state IN ('submitted','approved')",
        (legacy_epoch,),
    )
    for permit in permits:
        desk.transition(tx, permit, "cancelled", actor="system", cause=RETIRING_REASON)
    current_proof = tx.secrets.current.index("database", "lessonpass-v1")
    tx.execute("UPDATE service_settings SET value=? WHERE setting='key_check'", (current_proof,))
    tx.execute("DELETE FROM service_settings WHERE setting='key_check_next'")
    tx.execute(
        "UPDATE key_rotation SET state='closed', closed_at=?, closed_by=?, wrapped_previous=NULL, "
        "wrapped_next=NULL WHERE rotation_id=?",
        (tx.now, actor.username, rotation["rotation_id"]),
    )
    audit.record(
        tx, "key_rotation_closed", actor=actor.username, subject=rotation["rotation_id"],
        detail={
            "generation": rotation["generation"],
            "ended_seats": ended_seats,
            "cancelled_permits": len(permits),
            "staff_sessions_ended": len(staff_rows),
        },
    )
    return view(tx, actor)
