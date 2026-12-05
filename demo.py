from fastapi.testclient import TestClient

from app.auth import KeyStore
from app.main import create_app

store = KeyStore()
app = create_app(store)
client = TestClient(app)

keys = {
    "reader": store.issue("reader", ["read"]),
    "writer": store.issue("writer", ["read", "write"]),
    "admin": store.issue("admin", ["read", "admin"]),
    "old": store.issue("old-service", ["read"]),
}
store.revoke(keys["old"])

calls = [
    ("GET", "/public", None),
    ("GET", "/items", None),
    ("GET", "/items", "sk_wrong"),
    ("GET", "/items", keys["reader"]),
    ("GET", "/me", keys["reader"]),
    ("POST", "/items", keys["reader"]),
    ("POST", "/items", keys["writer"]),
    ("GET", "/admin/stats", keys["writer"]),
    ("GET", "/admin/stats", keys["admin"]),
    ("GET", "/me", keys["old"]),
]

print(f"{'method':<6} {'path':<14} {'key':<10} {'status':>6}  body")
for method, path, key in calls:
    headers = {"X-API-Key": key} if key else {}
    kwargs = {"headers": headers}
    if method == "POST":
        kwargs["json"] = {"name": "notebook", "price": 4.5}
    r = client.request(method, path, **kwargs)
    label = "none" if not key else ("sk_wrong" if key == "sk_wrong" else
                                    next(n for n, v in keys.items() if v == key))
    print(f"{method:<6} {path:<14} {label:<10} {r.status_code:>6}  {r.text[:70]}")
