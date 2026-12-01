from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

KDF_COST = 2 ** 14
KDF_BYTES = 32
PEPPER_BYTES = 32
DUMMY = "00000000000000000000000000000000:" + "00" * KDF_BYTES
PICKUP_ALPHABET = "23456789BCDFGHJKMNPQRSTVWXYZ"


class Secrets:
    def __init__(self, pepper: bytes):
        if len(pepper) != PEPPER_BYTES:
            raise ValueError("密钥必须正好为 32 字节")
        self._pepper = pepper

    @property
    def material(self) -> bytes:
        return self._pepper

    @classmethod
    def read(cls, path: Path) -> Secrets:
        with path.open("rb") as source:
            contents = source.read(PEPPER_BYTES + 1)
        return cls(contents)

    @classmethod
    def create(cls, path: Path) -> None:
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as output:
            output.write(secrets.token_bytes(PEPPER_BYTES))
            output.flush()
            os.fsync(output.fileno())

    def index(self, purpose: str, text: str) -> str:
        return hmac.new(
            self._pepper,
            purpose.encode("ascii") + b"\0" + text.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def digest(self, purpose: str, salt: bytes, text: str) -> bytes:
        password = bytes.fromhex(self.index(purpose, text))
        return hashlib.scrypt(password, salt=salt, n=KDF_COST, r=8, p=1, dklen=KDF_BYTES)

    def protect(self, purpose: str, text: str) -> str:
        salt = secrets.token_bytes(16)
        derived = self.digest(purpose, salt, text)
        return salt.hex() + ":" + derived.hex()

    def match(self, purpose: str, stored: str | None, text: str) -> bool:
        salt, expected = (stored or DUMMY).split(":")
        computed = self.digest(purpose, bytes.fromhex(salt), text)
        equal = hmac.compare_digest(computed, bytes.fromhex(expected))
        return stored is not None and equal


def bearer() -> str:
    return secrets.token_urlsafe(32)


def wrap_key(wrapper: bytes, context: str, target: bytes) -> str:
    """用已持有的服务密钥包裹另一份同长度密钥，数据库中只保存密文。"""
    if len(wrapper) != PEPPER_BYTES or len(target) != PEPPER_BYTES:
        raise ValueError("参与包裹的密钥必须正好为 32 字节")
    mask = hmac.new(wrapper, b"key-wrap\0" + context.encode("utf-8"), hashlib.sha256).digest()
    return bytes(a ^ b for a, b in zip(mask, target)).hex()


def unwrap_key(wrapper: bytes, context: str, wrapped: str) -> bytes:
    mask = hmac.new(wrapper, b"key-wrap\0" + context.encode("utf-8"), hashlib.sha256).digest()
    raw = bytes.fromhex(wrapped)
    if len(raw) != PEPPER_BYTES:
        raise ValueError("被包裹的密钥长度无效")
    return bytes(a ^ b for a, b in zip(mask, raw))


class KeyRing:
    """同时保存两代服务密钥：current 保护新凭据，legacy 仅用于核验旧凭据。"""

    def __init__(self, current: Secrets, generation: int, legacy: Secrets | None = None):
        if generation < 1:
            raise ValueError("密钥代号必须从 1 开始")
        if legacy is not None and generation < 2:
            raise ValueError("第一代密钥没有历史密钥")
        self._current = current
        self._legacy = legacy
        self.generation = generation

    @property
    def current(self) -> Secrets:
        return self._current

    @property
    def legacy(self) -> Secrets | None:
        return self._legacy

    def select(self, generation: int | None = None) -> Secrets:
        if generation is None or generation == self.generation:
            return self._current
        if self._legacy is not None and generation == self.generation - 1:
            return self._legacy
        raise KeyError(f"第 {generation} 代服务密钥已不可用")

    def index(self, purpose: str, text: str, generation: int | None = None) -> str:
        return self.select(generation).index(purpose, text)

    def digest(self, purpose: str, salt: bytes, text: str, generation: int | None = None) -> bytes:
        return self.select(generation).digest(purpose, salt, text)

    def protect(self, purpose: str, text: str) -> str:
        return self._current.protect(purpose, text)

    def match(self, purpose: str, stored: str | None, text: str, generation: int | None = None) -> bool:
        return self.select(generation).match(purpose, stored, text)


def lookup_code() -> str:
    return "".join(secrets.choice(PICKUP_ALPHABET) for _ in range(10))


def random_id() -> str:
    return secrets.token_hex(16)


def badge() -> str:
    return f"{secrets.randbelow(10 ** 10):010d}"
