"""Gemini AI assistant backend with optional website-provided key and MongoDB scan context."""

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

_DOTENV_PATH = Path(__file__).resolve().parent / ".env"

_COMMAND_RULES = [
    ("open_preview", ("open preview", "preview mode", "enter preview", "demo mode")),
    ("tab_scan", ("open scanner", "show scanner", "go to scanner", "scan tab")),
    ("tab_files", ("open files", "show files", "stored files", "mongodb files")),
    ("run_scan", ("run scan", "start scan", "scan now", "generate report", "generate pdf")),
    ("download_pdf", ("download pdf", "download report", "get pdf")),
    ("stone_transition", ("move stone", "transition stone", "shift stone", "animate stone", "click stone")),
    ("auth_register", ("create account", "register account", "sign up tab")),
    ("auth_login", ("sign in tab", "login tab", "show login")),
    ("sign_out", ("sign out", "log out", "logout")),
]


def _load_dotenv() -> None:
    """Load key=value pairs from .env into os.environ when not already set."""
    if not _DOTENV_PATH.is_file():
        return
    try:
        for raw_line in _DOTENV_PATH.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and val and not os.getenv(key, "").strip():
                os.environ[key] = val
    except OSError:
        pass


def _detect_action(text: str) -> Optional[str]:
    cleaned = re.sub(r"[^\w\s]", " ", text.lower())
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    for action, phrases in _COMMAND_RULES:
        if any(phrase in cleaned for phrase in phrases):
            return action
    return None


def _clean_for_speech(text: str) -> str:
    cleaned = re.sub(r"```[\s\S]*?```", " code snippet omitted. ", text)
    cleaned = re.sub(r"(?<=\d)\s*\*\s*(?=\d)", " times ", cleaned)
    cleaned = re.sub(r"[`*_#>\[\]]+", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _build_system_prompt(context_summary: str) -> str:
    base = (
        "You are Gemini, an AI assistant integrated into the SDLC Compliance Solution web application. "
        "Answer any user question accurately, helpfully, and conversationally. Keep answers clear and "
        "natural so they also sound great when read aloud via browser speech."
    )
    if context_summary:
        return f"{base}\n\nActive user workspace context:\n{context_summary}"
    return base


def _call_gemini(question: str, system_prompt: str, history: list[dict], api_key: str) -> tuple[str, str]:
    configured = os.getenv("GEMINI_MODEL", "").strip()
    candidate_models = []
    if configured and configured != "gemini-2.5-flash":
        candidate_models.append(configured)
    for fallback_model in ("gemini-3.5-flash-lite", "gemini-2.5-flash-lite"):
        if fallback_model not in candidate_models:
            candidate_models.append(fallback_model)

    contents = []
    for item in history[-8:]:
        role = "model" if item.get("role") == "assistant" else "user"
        text = str(item.get("text", "")).strip()
        if text:
            contents.append({"role": role, "parts": [{"text": text}]})
    contents.append({"role": "user", "parts": [{"text": question}]})

    errors = []
    try:
        from google import genai
        from google.genai import errors as genai_errors
        from google.genai import types as genai_types

        for label, use_vertex in [("AIStudio", False), ("VertexExpress", True)]:
            client = genai.Client(vertexai=use_vertex, api_key=api_key)
            for model in candidate_models:
                try:
                    resp = client.models.generate_content(
                        model=model,
                        contents=contents,
                        config=genai_types.GenerateContentConfig(system_instruction=system_prompt),
                    )
                    text = (resp.text or "").strip()
                    if text:
                        return text, model
                    errors.append(f"{label}/{model}: empty response")
                except genai_errors.APIError as exc:
                    errors.append(f"{label}/{model} HTTP {exc.code}: {exc.message or str(exc)}")
                    if exc.code in (401, 403):
                        break
                except Exception as exc:
                    errors.append(f"{label}/{model}: {exc}")
                    break
        raise ValueError(" | ".join(errors))
    except ImportError:
        pass

    payload = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": contents,
    }
    for model in candidate_models:
        endpoints = [
            (
                "AIStudio",
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            ),
            (
                "VertexExpress",
                f"https://aiplatform.googleapis.com/v1beta1/publishers/google/models/{model}:generateContent",
            ),
        ]
        for label, url in endpoints:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                candidates = data.get("candidates") or []
                parts = (candidates[0].get("content") or {}).get("parts") or [] if candidates else []
                answer = "".join(str(p.get("text", "")) for p in parts).strip()
                if answer:
                    return answer, model
                errors.append(f"{label}/{model}: empty response")
            except urllib.error.HTTPError as exc:
                err_body = ""
                try:
                    raw_err = exc.read().decode("utf-8", errors="replace")
                    parsed = json.loads(raw_err)
                    err_body = str((parsed.get("error") or {}).get("message") or raw_err)[:220]
                except (OSError, ValueError, TypeError):
                    pass
                errors.append(f"{label}/{model} HTTP {exc.code}: {err_body or exc.reason}")
            except urllib.error.URLError as exc:
                errors.append(f"{label}/{model} Network error: {exc.reason}")

    raise ValueError(" | ".join(errors) if errors else "Gemini request failed.")


def answer_user_question(
    question: str,
    history: Optional[list[dict]] = None,
    scan_doc: Optional[dict] = None,
    file_names: Optional[list[str]] = None,
    api_key: Optional[str] = None,
) -> dict[str, Any]:
    """Answer any question or command directly using Gemini."""
    _load_dotenv()
    clean_question = question.strip()
    chat_history = history or []
    files = file_names or []
    resolved_key = (api_key or "").strip() or os.getenv("GEMINI_API_KEY", "").strip()

    if not resolved_key:
        raise PermissionError(
            "No Gemini API key configured. Paste a Google AI Studio key (AIza...) in the Gemini panel."
        )

    context_lines = []
    if scan_doc:
        cov = scan_doc.get("coverage", {})
        qual = scan_doc.get("code_quality", {})
        context_lines.append(
            f"Latest scan ({scan_doc.get('requirement_file', '')}): "
            f"coverage={cov.get('coverage_percent', 0)}% "
            f"({cov.get('present_count', 0)}/{cov.get('total_requirements', 0)}), "
            f"quality={qual.get('score', 0)} ({qual.get('grade', 'N/A')}), "
            f"missing={[m.get('text', '') for m in cov.get('missing', [])[:5]]}, "
            f"suggestions={qual.get('suggestions', [])[:3]}"
        )
    if files:
        context_lines.append(f"Stored MongoDB files: {', '.join(files[:10])}")

    action = _detect_action(clean_question)
    if action:
        context_lines.append(f"Note: The UI is also executing the user's command '{action}'. Confirm it briefly.")

    system_prompt = _build_system_prompt("\n".join(context_lines))
    answer, model = _call_gemini(clean_question, system_prompt, chat_history, resolved_key)

    return {
        "answer": answer,
        "speech_text": _clean_for_speech(answer),
        "provider": "gemini",
        "model": model,
        "action": action,
    }
