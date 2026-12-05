"""A small FastAPI app showing per-scope API-key auth."""
from __future__ import annotations

from fastapi import Depends, FastAPI
from pydantic import BaseModel

from .auth import KeyRecord, KeyStore, make_header_dependency


class Item(BaseModel):
    name: str
    price: float


def create_app(store: KeyStore | None = None) -> FastAPI:
    store = store if store is not None else KeyStore()
    require = make_header_dependency(store)
    read = require("read")
    write = require("write")
    admin = require("admin")

    app = FastAPI(title="API key auth demo", version="1.0.0")
    app.state.store = store
    app.state.items: list[Item] = []

    @app.get("/public")
    def public():
        return {"ok": True, "auth": "none"}

    @app.get("/me")
    def me(key: KeyRecord = Depends(read)):
        return {"name": key.name, "scopes": sorted(key.scopes)}

    @app.get("/items")
    def list_items(key: KeyRecord = Depends(read)):
        return {"count": len(app.state.items), "items": app.state.items}

    @app.post("/items", status_code=201)
    def add_item(item: Item, key: KeyRecord = Depends(write)):
        app.state.items.append(item)
        return {"added": item.name, "by": key.name}

    @app.get("/admin/stats")
    def stats(key: KeyRecord = Depends(admin)):
        return {"keys": len(store), "items": len(app.state.items), "asked_by": key.name}

    return app


app = create_app()
