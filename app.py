"""FastAPI backend for auth, MongoDB GridFS file storage, and requirement/code scanning."""

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional
from urllib.parse import quote

import certifi
import gridfs
from bson import ObjectId
from bson.errors import InvalidId
from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from pymongo import MongoClient
from pymongo.errors import PyMongoError

from agent import answer_user_question
from pdf_report import build_scan_report_pdf
from scanner import (
    PROJECT_ALLOWED_EXTENSIONS,
    REQUIREMENT_EXTENSIONS,
    scan_requirement_and_project,
)

BASE_DIR = Path(__file__).resolve().parent
FRONTEND_FILE = BASE_DIR / "index.html" if (BASE_DIR / "index.html").exists() else BASE_DIR / "TCS"

_RAW_MONGO_ENV = os.getenv("MONGO_URI", "").strip().strip('"').strip("'")
MONGO_URI_CONFIGURED = bool(_RAW_MONGO_ENV)
MONGO_URI = _RAW_MONGO_ENV or "mongodb://localhost:27017"
MONGO_DB = os.getenv("MONGO_DB", "sdlc_files").strip() or "sdlc_files"
MAX_FILE_BYTES = 25 * 1024 * 1024  # 25 MB per file
SESSION_TTL_DAYS = 7
SESSION_COOKIE_NAME = "sdlc_session"

ALLOWED_EXTENSIONS = {
    "docs": REQUIREMENT_EXTENSIONS,
    "code": PROJECT_ALLOWED_EXTENSIONS,
}
REPORT_CATEGORY = "report"
VALID_LIST_CATEGORIES = {"docs", "code", REPORT_CATEGORY}
ALL_ALLOWED_EXTENSIONS = ALLOWED_EXTENSIONS["docs"] | ALLOWED_EXTENSIONS["code"]

_mongo_kwargs = {"serverSelectionTimeoutMS": 5000}
if MONGO_URI.startswith("mongodb+srv://") or "tls=true" in MONGO_URI.lower() or "ssl=true" in MONGO_URI.lower():
    _mongo_kwargs["tlsCAFile"] = certifi.where()

_client_init_error: Optional[str] = None
try:
    client = MongoClient(MONGO_URI, **_mongo_kwargs)
    db = client[MONGO_DB]
    fs = gridfs.GridFS(db)
    users_col = db["users"]
    sessions_col = db["sessions"]
    reports_col = db["scan_reports"]
    uploads_col = db["user_uploads"]
except Exception as exc:
    _client_init_error = f"{type(exc).__name__}: {exc}"
    client = None
    db = None
    fs = None
    users_col = None
    sessions_col = None
    reports_col = None
    uploads_col = None

_extra_origins = [o.strip() for o in os.getenv("CORS_ALLOW_ORIGINS", "").split(",") if o.strip()]

app = FastAPI(title="SDLC File Vault")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_extra_origins,
    allow_origin_regex=r"^(https?://(localhost|127\.0\.0\.1)(:\d+)?|https://[a-zA-Z0-9.-]+\.(netlify|vercel)\.app|null)$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={"detail": f"Server error ({type(exc).__name__}): {exc}"},
    )


class AuthPayload(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=128)


class AgentQuestionPayload(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    report_id: Optional[str] = None
    history: List[dict] = Field(default_factory=list)
    api_key: Optional[str] = None


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"{salt.hex()}:{digest.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, digest_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return hmac.compare_digest(actual, expected)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _ensure_mongo() -> None:
    if _client_init_error or client is None:
        raise HTTPException(
            status_code=503,
            detail=f"MongoDB client error: {_client_init_error or 'not initialized'}",
        )
    try:
        client.admin.command("ping")
    except PyMongoError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"MongoDB is not reachable: {exc}",
        ) from exc


def _create_session(username: str, response: Response) -> str:
    raw_token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    sessions_col.insert_one(
        {
            "token_hash": _hash_token(raw_token),
            "username": username,
            "created_at": now,
            "expires_at": now + timedelta(days=SESSION_TTL_DAYS),
        }
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_TTL_DAYS * 86400,
    )
    return raw_token


def _extract_token(
    authorization: Optional[str] = Header(default=None),
    session_cookie: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return session_cookie


def _lookup_session_username(token: str) -> Optional[str]:
    if sessions_col is None:
        return None
    session = sessions_col.find_one({"token_hash": _hash_token(token)})
    if not session:
        return None

    expires_at = session.get("expires_at")
    if isinstance(expires_at, datetime):
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at < datetime.now(timezone.utc):
            sessions_col.delete_one({"_id": session["_id"]})
            return None

    return session.get("username")


def get_current_user(token: Optional[str] = Depends(_extract_token)) -> str:
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in first.")
    _ensure_mongo()
    username = _lookup_session_username(token)
    if not username:
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
    return username


def _get_optional_user(token: Optional[str] = Depends(_extract_token)) -> Optional[str]:
    if not token:
        return None
    try:
        return _lookup_session_username(token)
    except PyMongoError:
        return None


def _category_for_extension(ext: str) -> str:
    return "docs" if ext in ALLOWED_EXTENSIONS["docs"] else "code"


def _serialize_grid_file(grid_file: gridfs.GridOut) -> dict:
    meta = grid_file.metadata or {}
    uploaded_at = meta.get("uploaded_at") or grid_file.upload_date
    if isinstance(uploaded_at, datetime):
        uploaded_iso = uploaded_at.isoformat()
    else:
        uploaded_iso = str(uploaded_at)

    return {
        "id": str(grid_file._id),
        "filename": grid_file.filename,
        "extension": meta.get("extension", Path(grid_file.filename).suffix.lower()),
        "category": meta.get("category", "docs"),
        "owner": meta.get("owner", ""),
        "size": grid_file.length,
        "content_type": meta.get("content_type", "application/octet-stream"),
        "uploaded_at": uploaded_iso,
    }


@app.get("/", response_class=HTMLResponse)
def serve_frontend() -> HTMLResponse:
    if not FRONTEND_FILE.exists():
        raise HTTPException(status_code=404, detail="Frontend file 'TCS' not found.")
    return HTMLResponse(content=FRONTEND_FILE.read_text(encoding="utf-8"))


@app.get("/api/health")
def health_check() -> dict:
    if _client_init_error or client is None:
        return {
            "status": "degraded",
            "mongodb": "disconnected",
            "uri_configured": MONGO_URI_CONFIGURED,
            "detail": _client_init_error or "MongoDB client failed to initialize.",
        }
    try:
        client.admin.command("ping")
        return {
            "status": "ok",
            "mongodb": "connected",
            "database": MONGO_DB,
            "uri_configured": MONGO_URI_CONFIGURED,
        }
    except PyMongoError as exc:
        return {
            "status": "degraded",
            "mongodb": "disconnected",
            "uri_configured": MONGO_URI_CONFIGURED,
            "detail": str(exc),
        }


@app.post("/api/auth/register")
def register_user(payload: AuthPayload, response: Response) -> dict:
    username = payload.username.strip().lower()
    if len(username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 non-space characters.")
    _ensure_mongo()

    if users_col.find_one({"username": username}):
        raise HTTPException(status_code=409, detail="An account with that username already exists.")

    users_col.insert_one(
        {
            "username": username,
            "password_hash": _hash_password(payload.password),
            "created_at": datetime.now(timezone.utc),
        }
    )
    token = _create_session(username, response)
    return {"username": username, "token": token}


@app.post("/api/auth/login")
def login_user(payload: AuthPayload, response: Response) -> dict:
    username = payload.username.strip().lower()
    if len(username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 non-space characters.")
    _ensure_mongo()
    user = users_col.find_one({"username": username})
    if not user or not _verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token = _create_session(username, response)
    return {"username": username, "token": token}


@app.get("/api/auth/me")
def current_session(username: str = Depends(get_current_user)) -> dict:
    return {"username": username}


@app.post("/api/auth/logout")
def logout_user(
    response: Response,
    token: Optional[str] = Depends(_extract_token),
) -> dict:
    if token:
        try:
            sessions_col.delete_one({"token_hash": _hash_token(token)})
        except PyMongoError:
            pass
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"logged_out": True}


@app.post("/api/upload")
async def upload_files(
    category: str = Form("docs"),
    files: List[UploadFile] = File(...),
    username: str = Depends(get_current_user),
) -> dict:
    if category not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Invalid upload category.")

    _ensure_mongo()
    allowed_for_tab = ALLOWED_EXTENSIONS[category]
    uploaded_records = []

    for upload in files:
        safe_name = Path(upload.filename or "untitled").name
        ext = Path(safe_name).suffix.lower()

        if ext not in ALL_ALLOWED_EXTENSIONS or ext not in allowed_for_tab:
            allowed_text = ", ".join(sorted(allowed_for_tab))
            raise HTTPException(
                status_code=400,
                detail=f"File '{safe_name}' is not allowed in this tab. Allowed: {allowed_text}",
            )

        content = await upload.read()
        if len(content) > MAX_FILE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"File '{safe_name}' exceeds the 25 MB limit.",
            )

        file_id = fs.put(
            content,
            filename=safe_name,
            metadata={
                "category": _category_for_extension(ext),
                "extension": ext,
                "owner": username,
                "content_type": upload.content_type or "application/octet-stream",
                "uploaded_at": datetime.now(timezone.utc),
            },
        )
        uploaded_records.append(
            {
                "id": str(file_id),
                "filename": safe_name,
                "extension": ext,
                "size": len(content),
            }
        )

    return {"uploaded": uploaded_records}


@app.get("/api/files")
def list_files(
    category: Optional[str] = Query(default=None),
    username: str = Depends(get_current_user),
) -> dict:
    _ensure_mongo()
    try:
        base_query = {"metadata.owner": username}
        query = dict(base_query)
        if category in VALID_LIST_CATEGORIES:
            query["metadata.category"] = category

        total_count = db["fs.files"].count_documents(base_query)
        cursor = fs.find(query).sort("uploadDate", -1)
        items = [_serialize_grid_file(grid_file) for grid_file in cursor]
        return {"files": items, "total_count": total_count}
    except PyMongoError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Could not query MongoDB: {exc}",
        ) from exc


@app.get("/api/files/{file_id}")
def download_file(
    file_id: str,
    username: str = Depends(get_current_user),
) -> Response:
    _ensure_mongo()
    try:
        object_id = ObjectId(file_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="Invalid file ID.") from exc

    try:
        grid_file = fs.get(object_id)
    except gridfs.errors.NoFile as exc:
        raise HTTPException(status_code=404, detail="File not found.") from exc

    meta = grid_file.metadata or {}
    if meta.get("owner") != username:
        raise HTTPException(status_code=403, detail="Not authorized to access this file.")

    content_type = meta.get("content_type", "application/octet-stream")
    safe_name = Path(grid_file.filename).name
    ascii_fallback = safe_name.encode("ascii", "ignore").decode("ascii").replace('"', "_") or "download"
    utf8_name = quote(safe_name)

    return Response(
        content=grid_file.read(),
        media_type=content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{utf8_name}'
        },
    )


@app.delete("/api/files/{file_id}")
def delete_file(
    file_id: str,
    username: str = Depends(get_current_user),
) -> dict:
    _ensure_mongo()
    try:
        object_id = ObjectId(file_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="Invalid file ID.") from exc

    try:
        grid_file = fs.get(object_id)
    except gridfs.errors.NoFile as exc:
        raise HTTPException(status_code=404, detail="File not found.") from exc

    if (grid_file.metadata or {}).get("owner") != username:
        raise HTTPException(status_code=403, detail="Not authorized to delete this file.")

    fs.delete(object_id)
    return {"deleted": file_id}


def _load_owned_gridfs_file(
    file_id: str, username: str, expected_category: str
) -> tuple[str, bytes, ObjectId, int]:
    try:
        object_id = ObjectId(file_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail=f"Invalid file ID '{file_id}'.") from exc

    try:
        grid_file = fs.get(object_id)
    except gridfs.errors.NoFile as exc:
        raise HTTPException(status_code=404, detail=f"Stored file '{file_id}' not found.") from exc

    meta = grid_file.metadata or {}
    if meta.get("owner") != username:
        raise HTTPException(status_code=403, detail="Not authorized to scan this file.")
    if meta.get("category") != expected_category:
        raise HTTPException(
            status_code=400,
            detail=f"File '{grid_file.filename}' is not in the '{expected_category}' category.",
        )
    data = grid_file.read()
    return Path(grid_file.filename).name, data, object_id, len(data)


@app.post("/api/scan")
async def scan_project_against_requirements(
    requirement_file: Optional[UploadFile] = File(default=None),
    project_files: Optional[List[UploadFile]] = File(default=None),
    requirement_file_id: Optional[str] = Form(default=None),
    project_file_ids: Optional[str] = Form(default=None),
    username: str = Depends(get_current_user),
) -> dict:
    _ensure_mongo()
    now = datetime.now(timezone.utc)

    req_bytes: bytes
    req_content_type = "application/octet-stream"
    req_grid_id: Optional[ObjectId] = None
    req_is_new_upload = False

    if requirement_file is not None and requirement_file.filename:
        req_name = Path(requirement_file.filename).name
        req_ext = Path(req_name).suffix.lower()
        if req_ext not in REQUIREMENT_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail="Requirement box accepts PDF or Word documents (.pdf, .doc, .docx) only.",
            )
        req_bytes = await requirement_file.read()
        if len(req_bytes) > MAX_FILE_BYTES:
            raise HTTPException(status_code=413, detail="Requirement document exceeds 25 MB limit.")
        req_content_type = requirement_file.content_type or "application/octet-stream"
        req_is_new_upload = True
    elif requirement_file_id:
        req_name, req_bytes, req_grid_id, _req_size = _load_owned_gridfs_file(
            requirement_file_id.strip(), username, "docs"
        )
    else:
        raise HTTPException(
            status_code=400,
            detail="Please provide a requirement document (.pdf, .doc, .docx).",
        )

    resolved_project_files: List[tuple[str, bytes]] = []
    new_project_uploads: List[tuple[str, bytes, str, str]] = []
    project_records: List[dict] = []

    if project_files:
        for upload in project_files:
            if not upload.filename:
                continue
            safe_name = Path(upload.filename).name
            ext = Path(safe_name).suffix.lower()
            if ext not in PROJECT_ALLOWED_EXTENSIONS:
                raise HTTPException(
                    status_code=400,
                    detail=f"Unsupported project file '{safe_name}'.",
                )
            content = await upload.read()
            if len(content) > MAX_FILE_BYTES:
                raise HTTPException(status_code=413, detail=f"Project file '{safe_name}' exceeds 25 MB limit.")
            resolved_project_files.append((safe_name, content))
            new_project_uploads.append(
                (safe_name, content, ext, upload.content_type or "application/octet-stream")
            )

    if project_file_ids:
        for raw_id in [part.strip() for part in project_file_ids.split(",") if part.strip()]:
            p_name, p_bytes, p_grid_id, p_size = _load_owned_gridfs_file(raw_id, username, "code")
            resolved_project_files.append((p_name, p_bytes))
            project_records.append(
                {
                    "file_id": str(p_grid_id),
                    "filename": p_name,
                    "extension": Path(p_name).suffix.lower(),
                    "size": p_size,
                }
            )

    if not resolved_project_files:
        raise HTTPException(
            status_code=400,
            detail="Please provide at least one project file (e.g. .html, .cpp, .py, .js, .zip).",
        )

    try:
        report = scan_requirement_and_project(req_name, req_bytes, resolved_project_files)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Persist files and PDF report only after scanning succeeds
    if req_is_new_upload:
        req_grid_id = fs.put(
            req_bytes,
            filename=req_name,
            metadata={
                "category": "docs",
                "extension": Path(req_name).suffix.lower(),
                "owner": username,
                "content_type": req_content_type,
                "uploaded_at": now,
            },
        )

    req_record = {
        "file_id": str(req_grid_id),
        "filename": req_name,
        "extension": Path(req_name).suffix.lower(),
        "size": len(req_bytes),
    }

    for safe_name, content, ext, content_type in new_project_uploads:
        proj_grid_id = fs.put(
            content,
            filename=safe_name,
            metadata={
                "category": "code",
                "extension": ext,
                "owner": username,
                "content_type": content_type,
                "uploaded_at": now,
            },
        )
        project_records.append(
            {
                "file_id": str(proj_grid_id),
                "filename": safe_name,
                "extension": ext,
                "size": len(content),
            }
        )

    created_at = datetime.now(timezone.utc)
    report_pdf_bytes = build_scan_report_pdf({"created_at": created_at, **report})
    report_pdf_name = f"{Path(req_name).stem}-scan-report.pdf"
    report_pdf_id = fs.put(
        report_pdf_bytes,
        filename=report_pdf_name,
        metadata={
            "category": REPORT_CATEGORY,
            "extension": ".pdf",
            "owner": username,
            "content_type": "application/pdf",
            "uploaded_at": created_at,
        },
    )

    record = {
        "owner": username,
        "created_at": created_at,
        "requirement_doc": req_record,
        "uploaded_project_files": project_records,
        "report_pdf": {
            "file_id": str(report_pdf_id),
            "filename": report_pdf_name,
            "size": len(report_pdf_bytes),
        },
        **report,
    }
    inserted = reports_col.insert_one(record)

    uploads_col.insert_one(
        {
            "owner": username,
            "uploaded_at": created_at,
            "requirement_doc": req_record,
            "project_files": project_records,
            "report_pdf": {
                "file_id": str(report_pdf_id),
                "filename": report_pdf_name,
                "size": len(report_pdf_bytes),
            },
            "report_id": str(inserted.inserted_id),
        }
    )

    return {
        "report_id": str(inserted.inserted_id),
        "report_pdf_file_id": str(report_pdf_id),
        "created_at": created_at.isoformat(),
        **report,
    }


@app.get("/api/reports")
def list_scan_reports(username: str = Depends(get_current_user)) -> dict:
    _ensure_mongo()
    cursor = reports_col.find({"owner": username}).sort("created_at", -1).limit(10)
    reports = []
    for doc in cursor:
        created_at = doc.get("created_at")
        reports.append(
            {
                "report_id": str(doc["_id"]),
                "created_at": created_at.isoformat() if isinstance(created_at, datetime) else str(created_at),
                "requirement_file": doc.get("requirement_file", ""),
                "project_files": doc.get("project_files", []),
                "coverage_percent": doc.get("coverage", {}).get("coverage_percent", 0),
                "quality_score": doc.get("code_quality", {}).get("score", 0),
                "quality_grade": doc.get("code_quality", {}).get("grade", "N/A"),
            }
        )
    return {"reports": reports}


@app.get("/api/reports/{report_id}/pdf")
def download_scan_report_pdf(
    report_id: str,
    username: str = Depends(get_current_user),
) -> Response:
    _ensure_mongo()
    try:
        object_id = ObjectId(report_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="Invalid report ID.") from exc

    doc = reports_col.find_one({"_id": object_id})
    if not doc:
        raise HTTPException(status_code=404, detail="Report not found.")
    if doc.get("owner") != username:
        raise HTTPException(status_code=403, detail="Not authorized to access this report.")

    pdf_bytes = build_scan_report_pdf(doc)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="sdlc-scan-report.pdf"'},
    )


@app.post("/api/agent/ask")
def ask_voice_agent(
    payload: AgentQuestionPayload,
    username: Optional[str] = Depends(_get_optional_user),
) -> dict:
    scan_doc: Optional[dict] = None
    file_names: List[str] = []

    if username:
        try:
            if payload.report_id:
                try:
                    scan_doc = reports_col.find_one({"_id": ObjectId(payload.report_id), "owner": username})
                except InvalidId:
                    scan_doc = None
            if not scan_doc:
                scan_doc = reports_col.find_one({"owner": username}, sort=[("created_at", -1)])

            for gf in fs.find({"metadata.owner": username}).sort("uploadDate", -1).limit(10):
                file_names.append(gf.filename)
        except PyMongoError:
            scan_doc = None
            file_names = []

    try:
        return answer_user_question(
            question=payload.question,
            history=payload.history,
            scan_doc=scan_doc,
            file_names=file_names,
            api_key=payload.api_key,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    reload_flag = os.getenv("UVICORN_RELOAD", "1") == "1"
    uvicorn.run("app:app", host=host, port=port, reload=reload_flag)