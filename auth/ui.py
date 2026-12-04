import json
import logging
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Literal

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.staticfiles import StaticFiles

from .config import AuthSettings
from .forms import FormPage, issue_csrf_token, set_csrf_cookie, templates

_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
_ENTRY = "src/main.tsx"
NO_STORE = {"Cache-Control": "no-store"}
logger = logging.getLogger(__name__)

PageKey = Literal["welcome", "sign-in", "sign-up", "dashboard"]
_TITLES: dict[PageKey, str] = {
    "welcome": "Welcome",
    "sign-in": "Sign in",
    "sign-up": "Create an account",
    "dashboard": "Dashboard",
}


class FrontendAssets(StaticFiles):
    async def check_config(self) -> None:
        # The build is optional for API-only use. A missing directory serves 404s.
        if Path(self.directory).exists():
            await super().check_config()


def frontend_assets() -> StaticFiles:
    return FrontendAssets(directory=_DIST / "assets", check_dir=False)


@dataclass(frozen=True)
class FrontendBuild:
    entry: str
    stylesheets: list[str]
    imports: list[str]


def _asset_url(filename: str) -> str:
    path = PurePosixPath(filename)
    if path.parts[:1] != ("assets",) or ".." in path.parts or not (_DIST / path).is_file():
        raise ValueError("Missing Vite asset")
    return f"/ui/{path}"


def _frontend_build() -> FrontendBuild:
    manifest = json.loads((_DIST / ".vite" / "manifest.json").read_text(encoding="utf-8"))
    stylesheets = []
    imports = []
    seen = set()

    def visit(key: str) -> None:
        if key in seen:
            return
        seen.add(key)
        chunk = manifest[key]
        for filename in chunk.get("css", []):
            href = _asset_url(filename)
            if href not in stylesheets:
                stylesheets.append(href)
        if key != _ENTRY:
            imports.append(_asset_url(chunk["file"]))
        for dependency in chunk.get("imports", []):
            visit(dependency)

    visit(_ENTRY)
    return FrontendBuild(_asset_url(manifest[_ENTRY]["file"]), stylesheets, imports)


def render_ui(request: Request, page: PageKey, props: dict, *, status_code: int = 200) -> Response:
    try:
        build = _frontend_build()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        logger.warning("Frontend build is unavailable. Run npm --prefix frontend run build.")
        return PlainTextResponse(
            "The web interface is temporarily unavailable.", status_code=503, headers=NO_STORE,
        )

    return templates.TemplateResponse(
        request,
        "react.html",
        {"title": _TITLES[page], "build": build, "bootstrap": {"page": page, "props": props}},
        status_code=status_code, headers=NO_STORE,
    )


def render_auth_form(
    request: Request,
    settings: AuthSettings,
    page: FormPage,
    now: datetime,
    *,
    email: str = "",
    errors: dict[str, str] | None = None,
    error: str | None = None,
    status: str | None = None,
    status_code: int = 200,
    signed_in: bool = False,
) -> Response:
    page_key: PageKey = "sign-in" if page.purpose == "sign-in" else "sign-up"
    csrf_token, nonce = issue_csrf_token(request, settings, page.purpose, now)
    response = render_ui(request, page_key, {
        "form": {
            "title": page.title,
            "action": page.action,
            "submit": page.submit,
            "fields": [asdict(field) for field in page.fields],
            "link_url": page.link_url,
            "link_label": page.link_label,
            "additional_links": page.additional_links,
        },
        "email": email,
        "errors": errors or {},
        "error": error,
        "status": status,
        "csrf_token": csrf_token,
        "signed_in": signed_in,
    }, status_code=status_code)
    set_csrf_cookie(request, settings, response, nonce)
    return response
