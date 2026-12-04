import json
import re

import httpx
from fastapi import FastAPI

from auth import routes, ui
from main import app


async def test_welcome_serves_assets_without_auth_or_database(monkeypatch, bootstrap):
    monkeypatch.delenv("AUTH_CSRF_SECRET", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

    async def fail_connect(database_url):
        raise AssertionError(f"Unexpected welcome database connection: {database_url}")

    monkeypatch.setattr(routes, "connect", fail_connect)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
        response = await client.get("/")
        assert response.status_code == 200 and response.headers["Cache-Control"] == "no-store"
        assert bootstrap(response) == {"page": "welcome", "props": {"signed_in": False}}

        scripts = re.findall(r'<script type="module" src="(/ui/assets/[^"]+)"', response.text)
        stylesheets = re.findall(r'<link rel="stylesheet" href="(/ui/assets/[^"]+)"', response.text)
        assert len(scripts) == 1 and stylesheets
        for url in scripts + stylesheets:
            asset = await client.get(url)
            assert asset.status_code == 200 and asset.content
            assert ("text/css" if url.endswith(".css") else "javascript") in asset.headers["content-type"]

        assert (await client.get("/ui/.vite/manifest.json")).status_code == 404
        assert (await client.get("/ui/assets/%2e%2e/.vite/manifest.json")).status_code == 404


async def test_missing_build_does_not_block_api_or_fail_asset_requests(monkeypatch, tmp_path):
    monkeypatch.setattr(ui, "_DIST", tmp_path / "missing")
    isolated = FastAPI()
    isolated.include_router(routes.router)
    isolated.mount("/ui/assets", ui.frontend_assets())
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=isolated), base_url="http://127.0.0.1",
    ) as client:
        response = await client.get("/")
        assert response.status_code == 503 and response.headers["Cache-Control"] == "no-store"
        assert (await client.get("/ui/assets/missing.js")).status_code == 404
        assert (await client.get("/docs")).status_code == 200


def test_build_includes_css_from_transitive_static_imports(monkeypatch, tmp_path):
    monkeypatch.setattr(ui, "_DIST", tmp_path)
    manifest = {
        "src/main.tsx": {"file": "assets/entry.js", "css": ["assets/entry.css"], "imports": ["a", "b"]},
        "a": {"file": "assets/a.js", "css": ["assets/a.css"], "imports": ["b"]},
        "b": {"file": "assets/b.js", "css": ["assets/a.css", "assets/b.css"]},
    }
    (tmp_path / ".vite").mkdir()
    (tmp_path / "assets").mkdir()
    (tmp_path / ".vite" / "manifest.json").write_text(json.dumps(manifest))
    for chunk in manifest.values():
        for file in [chunk["file"], *chunk["css"]]:
            (tmp_path / file).touch()

    build = ui._frontend_build()
    assert build.entry == "/ui/assets/entry.js"
    assert build.stylesheets == ["/ui/assets/entry.css", "/ui/assets/a.css", "/ui/assets/b.css"]
    assert build.imports == ["/ui/assets/a.js", "/ui/assets/b.js"]
