"""Vercel serverless entrypoint exposing the FastAPI application."""

import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app import app as _fastapi_app  # noqa: E402


async def app(scope, receive, send):
    """Restore original /api/... path when Vercel rewrites to /api/index.py."""
    if scope.get("type") == "http":
        raw_qs = scope.get("query_string", b"").decode("latin1")
        pairs = parse_qsl(raw_qs, keep_blank_values=True)
        restored_path = None
        kept_pairs = []
        for k, v in pairs:
            if k == "__vpath" and v:
                restored_path = v if v.startswith("/") else ("/" + v)
            else:
                kept_pairs.append((k, v))

        cur_path = scope.get("path", "")
        if restored_path and cur_path in ("/api/index", "/api/index.py", "/index", "/index.py", "/"):
            scope = dict(scope)
            scope["path"] = restored_path
            scope["raw_path"] = restored_path.encode("utf-8")
            new_qs = urlencode(kept_pairs, doseq=True)
            scope["query_string"] = new_qs.encode("latin1")

    await _fastapi_app(scope, receive, send)
