"""API-key issuing and checking. Only hashes of keys are stored."""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class KeyRecord:
    name: str
    scopes: frozenset
    key_hash: str

    def has(self, scope: str) -> bool:
        return scope in self.scopes


class KeyStore:
    """In-memory store keyed by the sha256 of each key.

    A plain dict lookup is used: the hash is a fixed-length digest, so timing
    does not reveal anything about the key itself. Real deployments keep this
    in a database with an index on the hash column.
    """

    def __init__(self) -> None:
        self._by_hash: dict[str, KeyRecord] = {}

    def issue(self, name: str, scopes=("read",), prefix: str = "sk_") -> str:
        raw = prefix + secrets.token_urlsafe(24)
        rec = KeyRecord(name=name, scopes=frozenset(scopes), key_hash=hash_key(raw))
        self._by_hash[rec.key_hash] = rec
        return raw

    def lookup(self, raw: str) -> KeyRecord | None:
        if not raw:
            return None
        return self._by_hash.get(hash_key(raw))

    def revoke(self, raw: str) -> bool:
        return self._by_hash.pop(hash_key(raw), None) is not None

    def __len__(self) -> int:
        return len(self._by_hash)


def make_header_dependency(store: KeyStore, header_name: str = "X-API-Key"):
    scheme = APIKeyHeader(name=header_name, auto_error=False)

    def require_scope(scope: str):
        """Dependency factory: 401 without a valid key, 403 without the scope."""

        def dependency(key: str | None = Security(scheme)) -> KeyRecord:
            if not key:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="missing API key",
                    headers={"WWW-Authenticate": header_name},
                )
            record = store.lookup(key)
            if record is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="invalid API key",
                )
            if not record.has(scope):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"key '{record.name}' lacks scope '{scope}'",
                )
            return record

        return dependency

    return require_scope


# kept importable for callers that build their own store before an app exists
_DEFAULT_STORE = KeyStore()
require_scope = make_header_dependency(_DEFAULT_STORE)
