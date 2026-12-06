"""Requirement document text scanner and project code quality analyzer."""

import ast
import io
import re
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from docx import Document
from pypdf import PdfReader

REQUIREMENT_EXTENSIONS = {".pdf", ".doc", ".docx","txt","md"}
PROJECT_TEXT_EXTENSIONS = {
    ".html",
    ".htm",
    ".cpp",
    ".cc",
    ".cxx",
    ".c",
    ".h",
    ".hpp",
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".css",
    ".scss",
    ".json",
    ".md",
    ".txt",
    ".sql",
    ".java",
}
PROJECT_ALLOWED_EXTENSIONS = PROJECT_TEXT_EXTENSIONS | {".zip"}

MAX_ZIP_EXTRACT_BYTES = 20 * 1024 * 1024
SKIP_ARCHIVE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

STOPWORDS: Set[str] = {
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "can", "could",
    "do", "does", "done", "each", "ensure", "for", "from", "had", "has", "have",
    "in", "include", "including", "into", "is", "it", "its", "may", "must", "need",
    "needs", "no", "not", "of", "on", "or", "per", "provide", "required", "requires",
    "shall", "should", "so", "support", "system", "that", "the", "their", "them",
    "then", "there", "these", "this", "to", "use", "used", "using", "user", "users",
    "via", "was", "were", "when", "where", "which", "while", "will", "with", "would",
    "able", "all", "allow", "allows", "also", "any", "application", "app", "page",
    "feature", "features", "requirement", "requirements", "project", "data",
}


def _decode_plain_text_fallback(content: bytes) -> Optional[str]:
    """Return decoded text if bytes are mostly printable plain text (e.g. text saved as .pdf/.doc)."""
    if b"\x00" in content[:512]:
        return None
    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError:
        decoded = content.decode("latin-1", errors="ignore")
    stripped = decoded.strip()
    if not stripped:
        return None
    printable = sum(1 for ch in stripped if ch.isprintable() or ch in "\r\n\t")
    if printable / len(stripped) >= 0.9:
        return stripped
    return None


def extract_requirement_text(filename: str, content: bytes) -> str:
    """Extract readable text from a PDF, DOCX, or legacy DOC requirement document."""
    ext = Path(filename).suffix.lower()
    if ext not in REQUIREMENT_EXTENSIONS:
        raise ValueError(f"Unsupported requirement format '{ext}'. Use .pdf, .doc, or .docx.")

    if not content:
        raise ValueError(f"Requirement file '{filename}' is empty.")

    if ext == ".pdf":
        if not content.lstrip().startswith(b"%PDF"):
            plain = _decode_plain_text_fallback(content)
            if plain:
                return plain
            raise ValueError(f"'{filename}' does not have a valid %PDF header.")

        try:
            reader = PdfReader(io.BytesIO(content))
            pages = [page.extract_text() or "" for page in reader.pages]
        except Exception as exc:
            raise ValueError(f"Could not read PDF '{filename}': {exc}") from exc

        text = "\n".join(pages).strip()
        if not text:
            raise ValueError(
                f"No selectable text could be extracted from '{filename}'. "
                "If this is a scanned image PDF, export a text-based PDF or DOCX."
            )
        return text

    if ext == ".docx":
        try:
            doc = Document(io.BytesIO(content))
            parts: List[str] = []
            for para in doc.paragraphs:
                if para.text.strip():
                    parts.append(para.text.strip())
            for table in doc.tables:
                for row in table.rows:
                    cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
                    if cells:
                        parts.append(" | ".join(cells))
            text = "\n".join(parts).strip()
        except Exception as exc:
            plain = _decode_plain_text_fallback(content)
            if plain:
                return plain
            raise ValueError(f"Could not read Word document '{filename}': {exc}") from exc

        if not text:
            raise ValueError(f"No readable text found inside '{filename}'.")
        return text

    # Legacy binary .doc or RTF/plain-text .doc fallback
    text_utf8 = content.decode("utf-8", errors="ignore")
    if text_utf8.lstrip().startswith("{\\rtf"):
        stripped = re.sub(r"\\[a-zA-Z]+\d*\s?|[{}]", " ", text_utf8)
        cleaned = re.sub(r"\s+", " ", stripped).strip()
        if cleaned:
            return cleaned

    ascii_runs = re.findall(r"[A-Za-z0-9][A-Za-z0-9\s.,:;()\-_/|]{6,}", content.decode("latin-1", errors="ignore"))
    utf16_runs = re.findall(
        r"[A-Za-z0-9][A-Za-z0-9\s.,:;()\-_/|]{6,}",
        content.decode("utf-16-le", errors="ignore"),
    )
    combined = "\n".join(utf16_runs if len(utf16_runs) >= len(ascii_runs) else ascii_runs).strip()
    if not combined:
        raise ValueError(
            f"Could not extract text from legacy .doc file '{filename}'. "
            "Please save it as .docx or .pdf and try again."
        )
    return combined


def _tokenize_identifier_aware(text: str) -> Set[str]:
    """Tokenize source/requirement text while splitting camelCase and snake_case."""
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    raw_tokens = re.findall(r"[a-zA-Z0-9]+", expanded.lower())
    tokens: Set[str] = set()
    for tok in raw_tokens:
        if len(tok) >= 2:
            tokens.add(tok)
            if tok.endswith("s") and len(tok) > 4:
                tokens.add(tok[:-1])
            if tok.endswith("ing") and len(tok) > 5:
                tokens.add(tok[:-3])
    return tokens


def _keywords_for_requirement(line: str) -> List[str]:
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", line)
    raw = re.findall(r"[a-zA-Z0-9]+", expanded.lower())
    keywords: List[str] = []
    seen: Set[str] = set()
    for word in raw:
        if len(word) < 3 or word in STOPWORDS or word.isdigit():
            continue
        if word not in seen:
            seen.add(word)
            keywords.append(word)
    return keywords


def extract_requirements(req_text: str) -> List[dict]:
    """Parse structured requirement items from extracted document text."""
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in req_text.splitlines()]
    candidates: List[str] = []
    seen_norm: Set[str] = set()

    bullet_or_id = re.compile(
        r"^(?:[-*•▪◦]|\d+(?:\.\d+)*[.)]|(?:FR|NFR|REQ|SR|US)[-_ ]?\d+[:.)\-]?)\s+",
        re.IGNORECASE,
    )
    modal_verb = re.compile(r"\b(?:shall|must|should|needs?\s+to|required\s+to|will)\b", re.IGNORECASE)

    for raw in lines:
        if not raw or re.fullmatch(r"page\s+\d+(?:\s+of\s+\d+)?", raw, re.IGNORECASE):
            continue

        is_bullet = bool(bullet_or_id.match(raw))
        cleaned = bullet_or_id.sub("", raw).strip()
        if len(cleaned) < 12 and not is_bullet:
            continue

        if is_bullet or modal_verb.search(cleaned) or "|" in raw or ":" in cleaned or len(cleaned) >= 24:
            keywords = _keywords_for_requirement(cleaned)
            if not keywords:
                continue
            norm_key = cleaned.lower()
            if norm_key not in seen_norm:
                seen_norm.add(norm_key)
                candidates.append(cleaned)

    # Fallback: split by sentences if line-based parsing yielded very few items
    if len(candidates) < 2:
        sentences = re.split(r"(?<=[.!?])\s+", re.sub(r"\s+", " ", req_text).strip())
        for sentence in sentences:
            sentence = sentence.strip()
            if len(sentence) < 16:
                continue
            keywords = _keywords_for_requirement(sentence)
            if keywords and sentence.lower() not in seen_norm:
                seen_norm.add(sentence.lower())
                candidates.append(sentence)

    items = []
    for idx, text in enumerate(candidates[:80], start=1):
        items.append(
            {
                "id": f"REQ-{idx:02d}",
                "text": text,
                "keywords": _keywords_for_requirement(text),
            }
        )
    return items


def extract_project_sources(project_files: List[Tuple[str, bytes]]) -> Dict[str, str]:
    """Read uploaded source files and safely unpack .zip project archives."""
    sources: Dict[str, str] = {}
    extracted_total = 0

    for raw_name, content in project_files:
        safe_name = Path(raw_name or "untitled").name
        ext = Path(safe_name).suffix.lower()

        if ext == ".zip":
            try:
                with zipfile.ZipFile(io.BytesIO(content)) as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        member_parts = Path(info.filename).parts
                        if any(part in SKIP_ARCHIVE_DIRS or part == ".." for part in member_parts):
                            continue
                        member_ext = Path(info.filename).suffix.lower()
                        if member_ext not in PROJECT_TEXT_EXTENSIONS:
                            continue
                        extracted_total += info.file_size
                        if extracted_total > MAX_ZIP_EXTRACT_BYTES:
                            raise ValueError("Extracted project files exceed 20 MB limit.")
                        data = zf.read(info)
                        sources[info.filename] = data.decode("utf-8", errors="ignore")
            except zipfile.BadZipFile as exc:
                raise ValueError(f"Project archive '{safe_name}' is not a valid .zip file.") from exc
        elif ext in PROJECT_TEXT_EXTENSIONS:
            sources[safe_name] = content.decode("utf-8", errors="ignore")
        else:
            raise ValueError(f"Unsupported project file '{safe_name}'.")

    if not sources:
        raise ValueError("No readable source files found in the uploaded project.")
    return sources


def compare_requirements_against_project(
    requirements: List[dict],
    project_sources: Dict[str, str],
) -> dict:
    """Check which requirements are implemented/present vs missing in project sources."""
    file_tokens: Dict[str, Set[str]] = {
        path: _tokenize_identifier_aware(f"{path}\n{code}")
        for path, code in project_sources.items()
    }
    lowered_files: Dict[str, str] = {
        path: f"{path}\n{code}".lower()
        for path, code in project_sources.items()
    }

    present: List[dict] = []
    missing: List[dict] = []

    for req in requirements:
        keywords: List[str] = req["keywords"]
        matched_keywords: Set[str] = set()
        matched_files: List[str] = []

        for path, tokens in file_tokens.items():
            file_hits = 0
            text_lower = lowered_files[path]
            for kw in keywords:
                if kw in tokens or (len(kw) >= 4 and kw in text_lower):
                    matched_keywords.add(kw)
                    file_hits += 1
            if file_hits > 0:
                matched_files.append(path)

        unmatched = [kw for kw in keywords if kw not in matched_keywords]
        ratio = (len(matched_keywords) / len(keywords)) if keywords else 0.0
        is_present = (
            ratio >= 0.5
            or (len(keywords) >= 4 and len(matched_keywords) >= 2 and ratio >= 0.35)
        )

        entry = {
            "id": req["id"],
            "text": req["text"],
            "match_percent": round(ratio * 100),
            "matched_keywords": sorted(matched_keywords),
            "missing_keywords": unmatched,
            "matched_files": matched_files[:5],
        }
        if is_present:
            present.append(entry)
        else:
            missing.append(entry)

    total = len(requirements)
    coverage = round((len(present) / total) * 100) if total else 0
    return {
        "total_requirements": total,
        "present_count": len(present),
        "missing_count": len(missing),
        "coverage_percent": coverage,
        "present": present,
        "missing": missing,
    }


def _add_issue(
    issues: List[dict],
    severity: str,
    file_path: str,
    issue: str,
    suggestion: str,
    penalty: int,
) -> int:
    issues.append(
        {
            "severity": severity,
            "file": file_path,
            "issue": issue,
            "suggestion": suggestion,
        }
    )
    return penalty


def analyze_code_quality(project_sources: Dict[str, str], missing_requirements: List[dict]) -> dict:
    """Run static quality checks across uploaded project files and generate suggestions."""
    issues: List[dict] = []
    file_reports: List[dict] = []
    total_lines = 0
    total_comment_lines = 0
    score = 100

    secret_pattern = re.compile(
        r"""(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*["'][^"']{6,}["']""",
        re.IGNORECASE,
    )

    for path, code in project_sources.items():
        ext = Path(path).suffix.lower()
        lines = code.splitlines()
        line_count = len(lines)
        total_lines += line_count
        file_penalties = 0

        if not code.strip():
            file_penalties += _add_issue(
                issues, "High", path, "File is empty.",
                f"Implement or remove empty file '{path}'.", 10,
            )

        comment_lines = sum(
            1 for ln in lines
            if ln.strip().startswith(("#", "//", "/*", "*", "<!--"))
        )
        total_comment_lines += comment_lines

        long_lines = [idx + 1 for idx, ln in enumerate(lines) if len(ln) > 120]
        if len(long_lines) > 3:
            file_penalties += _add_issue(
                issues, "Low", path,
                f"{len(long_lines)} lines exceed 120 characters (e.g. line {long_lines[0]}).",
                "Wrap long lines or extract helper variables/functions for readability.", 3,
            )

        if secret_pattern.search(code):
            file_penalties += _add_issue(
                issues, "High", path,
                "Possible hardcoded secret, password, or API key detected.",
                "Move credentials to environment variables (.env) instead of hardcoding them.", 12,
            )

        if ext in {".html", ".htm"}:
            lower = code.lower()
            if "<!doctype html>" not in lower:
                file_penalties += _add_issue(
                    issues, "Medium", path, "Missing <!DOCTYPE html> declaration.",
                    "Add <!DOCTYPE html> at line 1 to ensure standards-mode rendering.", 4,
                )
            if "<meta name=\"viewport\"" not in lower and "<meta name='viewport'" not in lower:
                file_penalties += _add_issue(
                    issues, "Low", path, "Missing responsive viewport meta tag.",
                    "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"> in <head>.", 2,
                )
            if "innerhtml" in lower:
                file_penalties += _add_issue(
                    issues, "Medium", path, "Direct innerHTML assignment found (XSS risk if interpolating user input).",
                    "Prefer textContent / document.createElement() for untrusted strings.", 5,
                )
            if "<img" in lower and "alt=" not in lower:
                file_penalties += _add_issue(
                    issues, "Low", path, "Image tag missing alt attribute.",
                    "Add descriptive alt attributes to all <img> elements for accessibility.", 2,
                )

        elif ext in {".cpp", ".cc", ".cxx", ".h", ".hpp", ".c"}:
            if code.count("{") != code.count("}"):
                file_penalties += _add_issue(
                    issues, "High", path, "Unbalanced curly braces '{' and '}' detected.",
                    "Fix mismatched braces so the C/C++ file compiles cleanly.", 15,
                )
            if re.search(r"\busing\s+namespace\s+std\s*;", code):
                file_penalties += _add_issue(
                    issues, "Low", path, "Global 'using namespace std;' pollutes namespace scope.",
                    "Prefer explicit std:: prefixes (especially in headers).", 3,
                )
            if re.search(r"\b(gets|strcpy|strcat|sprintf)\s*\(", code):
                file_penalties += _add_issue(
                    issues, "High", path, "Unsafe C string function (gets/strcpy/strcat/sprintf) used.",
                    "Replace with std::string or bounded alternatives (fgets, snprintf, strncpy).", 10,
                )
            if re.search(r"\bnew\b", code) and not re.search(r"\b(unique_ptr|shared_ptr|delete)\b", code):
                file_penalties += _add_issue(
                    issues, "Medium", path, "Raw 'new' allocation without matching delete or smart pointer.",
                    "Use std::unique_ptr / std::shared_ptr or RAII containers (std::vector).", 6,
                )

        elif ext == ".py":
            try:
                tree = ast.parse(code, filename=path)
                funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                long_funcs = [
                    f.name for f in funcs
                    if getattr(f, "end_lineno", f.lineno) - f.lineno > 55
                ]
                if long_funcs:
                    file_penalties += _add_issue(
                        issues, "Low", path,
                        f"Long function(s) (>55 lines): {', '.join(long_funcs[:4])}.",
                        "Split large functions into smaller single-purpose helpers.", 3,
                    )
            except SyntaxError as exc:
                file_penalties += _add_issue(
                    issues, "High", path,
                    f"Python syntax error on line {exc.lineno}: {exc.msg}.",
                    "Fix the syntax error before running or deploying.", 18,
                )
            if re.search(r"except\s*:", code):
                file_penalties += _add_issue(
                    issues, "Medium", path, "Bare 'except:' clause catches SystemExit/KeyboardInterrupt.",
                    "Catch specific exception types (e.g., except ValueError as exc:).", 5,
                )
            if re.search(r"\b(eval|exec)\s*\(", code):
                file_penalties += _add_issue(
                    issues, "High", path, "Dynamic eval()/exec() execution detected.",
                    "Avoid eval/exec on untrusted input; use ast.literal_eval or explicit dispatch.", 10,
                )

        elif ext in {".js", ".jsx", ".ts", ".tsx"}:
            if code.count("{") != code.count("}"):
                file_penalties += _add_issue(
                    issues, "High", path, "Unbalanced curly braces '{' and '}' detected.",
                    "Verify block/function delimiters match cleanly.", 15,
                )
            if re.search(r"\bvar\s+\w+", code):
                file_penalties += _add_issue(
                    issues, "Low", path, "Legacy 'var' declaration used.",
                    "Replace 'var' with block-scoped 'const' or 'let'.", 2,
                )
            if re.search(r"\beval\s*\(", code):
                file_penalties += _add_issue(
                    issues, "High", path, "eval() usage introduces code-injection risk.",
                    "Remove eval() and replace with safe JSON.parse or explicit logic.", 10,
                )

        score -= file_penalties
        file_reports.append(
            {
                "file": path,
                "lines": line_count,
                "comments": comment_lines,
                "issues_found": sum(1 for item in issues if item["file"] == path),
            }
        )

    comment_ratio = round((total_comment_lines / total_lines) * 100, 1) if total_lines else 0.0
    if total_lines > 40 and comment_ratio < 3.0:
        score -= _add_issue(
            issues, "Low", "Project Overall",
            f"Low code documentation/comment ratio ({comment_ratio}%).",
            "Add concise docstrings and comments explaining non-obvious business logic.", 4,
        )

    if missing_requirements:
        score -= min(20, len(missing_requirements) * 3)

    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    suggestions: List[dict] = []
    seen_suggestions: Set[str] = set()
    for item in issues:
        key = f"{item['file']}::{item['suggestion']}"
        if key not in seen_suggestions:
            seen_suggestions.add(key)
            suggestions.append(item)

    if missing_requirements:
        sample = ", ".join(req["id"] for req in missing_requirements[:5])
        suggestions.insert(
            0,
            {
                "severity": "High",
                "file": "Requirements Coverage",
                "issue": f"{len(missing_requirements)} requirement(s) appear missing from the project ({sample}).",
                "suggestion": "Implement the missing requirement items listed above and re-run the scanner.",
            },
        )

    if not suggestions:
        suggestions.append(
            {
                "severity": "Info",
                "file": "Project Overall",
                "issue": "No major quality issues detected.",
                "suggestion": "Keep adding automated unit/integration tests as the project grows.",
            }
        )

    return {
        "score": score,
        "grade": grade,
        "total_files": len(project_sources),
        "total_lines": total_lines,
        "comment_ratio_percent": comment_ratio,
        "files": file_reports,
        "issues": issues,
        "suggestions": suggestions,
    }


def scan_requirement_and_project(
    req_filename: str,
    req_content: bytes,
    project_files: List[Tuple[str, bytes]],
) -> dict:
    """Run full requirement extraction, project coverage scan, and code quality audit."""
    req_text = extract_requirement_text(req_filename, req_content)
    requirements = extract_requirements(req_text)
    if not requirements:
        raise ValueError(
            f"Could not identify distinct requirement statements inside '{req_filename}'."
        )

    project_sources = extract_project_sources(project_files)
    coverage = compare_requirements_against_project(requirements, project_sources)
    quality = analyze_code_quality(project_sources, coverage["missing"])

    return {
        "requirement_file": req_filename,
        "extracted_characters": len(req_text),
        "project_files": sorted(project_sources.keys()),
        "coverage": coverage,
        "code_quality": quality,
    }
