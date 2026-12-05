import pytest
from fastapi.testclient import TestClient

from app.auth import KeyStore, hash_key
from app.main import create_app


@pytest.fixture()
def client_and_keys():
    store = KeyStore()
    app = create_app(store)
    keys = {
        "reader": store.issue("reader", ["read"]),
        "writer": store.issue("writer", ["read", "write"]),
        "admin": store.issue("admin", ["read", "admin"]),
    }
    return TestClient(app), store, keys


def test_public_needs_no_key(client_and_keys):
    client, _, _ = client_and_keys
    assert client.get("/public").status_code == 200


def test_missing_key_is_401(client_and_keys):
    client, _, _ = client_and_keys
    r = client.get("/items")
    assert r.status_code == 401
    assert r.json()["detail"] == "missing API key"
    assert r.headers["www-authenticate"] == "X-API-Key"


def test_bad_key_is_401(client_and_keys):
    client, _, _ = client_and_keys
    r = client.get("/items", headers={"X-API-Key": "sk_nope"})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


def test_read_scope_allows_read(client_and_keys):
    client, _, keys = client_and_keys
    r = client.get("/items", headers={"X-API-Key": keys["reader"]})
    assert r.status_code == 200
    assert r.json()["count"] == 0


def test_read_scope_blocks_write(client_and_keys):
    client, _, keys = client_and_keys
    r = client.post("/items", json={"name": "pen", "price": 2.0},
                    headers={"X-API-Key": keys["reader"]})
    assert r.status_code == 403
    assert "write" in r.json()["detail"]


def test_write_scope_creates_item(client_and_keys):
    client, _, keys = client_and_keys
    r = client.post("/items", json={"name": "pen", "price": 2.0},
                    headers={"X-API-Key": keys["writer"]})
    assert r.status_code == 201
    assert r.json() == {"added": "pen", "by": "writer"}
    assert client.get("/items", headers={"X-API-Key": keys["reader"]}).json()["count"] == 1


def test_admin_scope_required(client_and_keys):
    client, _, keys = client_and_keys
    assert client.get("/admin/stats", headers={"X-API-Key": keys["writer"]}).status_code == 403
    r = client.get("/admin/stats", headers={"X-API-Key": keys["admin"]})
    assert r.status_code == 200
    assert r.json()["asked_by"] == "admin"


def test_me_reports_scopes(client_and_keys):
    client, _, keys = client_and_keys
    r = client.get("/me", headers={"X-API-Key": keys["writer"]})
    assert r.json() == {"name": "writer", "scopes": ["read", "write"]}


def test_revoked_key_stops_working(client_and_keys):
    client, store, keys = client_and_keys
    assert client.get("/me", headers={"X-API-Key": keys["reader"]}).status_code == 200
    assert store.revoke(keys["reader"]) is True
    assert client.get("/me", headers={"X-API-Key": keys["reader"]}).status_code == 401
    assert store.revoke(keys["reader"]) is False


def test_store_never_keeps_the_raw_key():
    store = KeyStore()
    raw = store.issue("svc", ["read"])
    assert raw not in store._by_hash
    assert store._by_hash[hash_key(raw)].name == "svc"
    assert len(store) == 1


def test_issue_returns_unique_keys():
    store = KeyStore()
    keys = {store.issue(f"k{i}") for i in range(50)}
    assert len(keys) == 50
