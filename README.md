# fastapi-api-key-auth

Per-scope API-key authentication for FastAPI: keys are issued once, only their SHA-256 hashes are stored, and each route declares the scope it needs. Missing or unknown key gives 401, a key without the scope gives 403.

## What is here

- `app/auth.py` - `KeyStore` (issue, lookup, revoke) storing only hashes, and `make_header_dependency`, a dependency factory that returns a `require_scope(scope)` dependency.
- `app/main.py` - `create_app(store)` app factory with `/public`, `/me`, `/items` (GET needs read, POST needs write) and `/admin/stats` (admin).
- `tests/test_app.py` - 11 tests: 401s, 403s, scope checks, revocation, and that the raw key is never stored.
- `demo.py` - calls every route with every key and prints the status table.

## Run it

```
pip install fastapi httpx pytest
python3 -m pytest -q
python3 demo.py
```

## Real output (`python3 demo.py`, this machine)

```
method path           key        status  body
GET    /public        none          200  {"ok":true,"auth":"none"}
GET    /items         none          401  {"detail":"missing API key"}
GET    /items         sk_wrong      401  {"detail":"invalid API key"}
GET    /items         reader        200  {"count":0,"items":[]}
GET    /me            reader        200  {"name":"reader","scopes":["read"]}
POST   /items         reader        403  {"detail":"key 'reader' lacks scope 'write'"}
POST   /items         writer        201  {"added":"notebook","by":"writer"}
GET    /admin/stats   writer        403  {"detail":"key 'writer' lacks scope 'admin'"}
GET    /admin/stats   admin         200  {"keys":3,"items":1,"asked_by":"admin"}
GET    /me            old           401  {"detail":"invalid API key"}
```

Tests: `11 passed, 1 warning in 0.21s` (the suite also prints one Starlette deprecation warning about `httpx` in this environment; it does not affect the results)

## What the numbers say

- The full status matrix behaves as intended: no key 401, wrong key 401, right key with the wrong scope 403, right scope 200/201, revoked key back to 401.
- The 403 body names the key and the missing scope, which makes debugging a client integration much easier than a generic "forbidden".
- Only the hash is stored, so a leak of the store does not leak usable keys. Lookup is a dict hit on the digest, which is constant-time in the key itself.

## Limits

- In-memory store: keys vanish on restart, and it does not scale past one process. A real deployment needs a table with an index on `key_hash`, plus rotation and expiry (`created_at`/`expires_at`), which are not implemented.
- No rate limiting, no per-key quotas, no audit log of which key called what. Authentication only.
- Keys travel in a header and are compared by digest; there is no HMAC request signing, so this is not protection against a compromised transport.
