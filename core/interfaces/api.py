"""VibeArmor v2.0 Production FastAPI Server:
  - Multi-Workspace Project Registry (Live GitHub Repo Clone, .zip Archive Upload, Reference Apps)
  - Real-time NDJSON Streaming Neuro-Symbolic Scan & Auto-Heal Telemetry
  - Git `.patch`, Healed `.zip`, and Printable DPDP/OWASP Verification Certificate Exports
  - Genuinely Executable Live SQLite + Dynamic Python Exploit Runner
  - Live Read-Only Supabase PostgREST Exposure Auditor
"""

from __future__ import annotations

import io
import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.graph.sql_rls_parser import DPDP_PII_PATTERNS
from core.engine import scan_and_heal
from core.exporter import (
    build_audit_certificate_html,
    build_git_patch,
    build_workspace_zip,
    compute_security_score,
    compute_workspace_digest,
)
from core.interfaces.live_target import execute_live_exploit_suite
from core.models import ScanAndHealReport
from core.remediators.slm_mss import get_slm_status

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEMO_TEMPLATE_DIR = PROJECT_ROOT / "vibebazaar-demo" / "template_vulnerable"
DEMO_WORKSPACE_DIR = PROJECT_ROOT / "vibebazaar-demo" / "workspace"
WORKSPACES_STORE = PROJECT_ROOT / "workspaces_store"
EVAL_RESULTS_PATH = PROJECT_ROOT / "eval" / "results.json"
STATIC_UI_DIR = PROJECT_ROOT / "core" / "static_ui"

SKIP_DIRS = {".git", "node_modules", ".vibearmor", "__pycache__", ".next", "dist", "build", ".venv", "venv"}
TEXT_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".sql", ".json", ".yaml", ".yml",
    ".toml", ".md", ".env", ".local", ".example", ".txt", ".html", ".css", ".sh",
}

app = FastAPI(
    title="VibeArmor v2.0 — Neuro-Symbolic DevSecOps Platform",
    version="2.0.0",
    description="Track 03 · R1: Vibe-coded and vulnerable — Team NeXGen Coder's",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory cache of latest reports per project_id (backed on disk in WORKSPACES_STORE)
_PROJECT_META: Dict[str, Dict[str, Any]] = {}
_PROJECT_REPORTS: Dict[str, ScanAndHealReport] = {}


class SandboxFile(BaseModel):
    path: str
    content: str


class SandboxRequest(BaseModel):
    files: List[SandboxFile] = Field(default_factory=list)
    auto_heal: bool = True
    allow_slm: bool = True


class GitHubImportRequest(BaseModel):
    repo_url: str
    branch: Optional[str] = None
    subpath: Optional[str] = None


class ExploitProbeRequest(BaseModel):
    sqli_payload: str = "' OR '1'='1"
    caller_role: str = "anon"
    caller_uid: str = ""
    razorpay_order_id: str = "VB-MYS-9083"
    razorpay_payment_id: str = "pay_forged_zero_rupee_00"
    razorpay_signature: str = ""


class SupabaseLiveAuditRequest(BaseModel):
    supabase_url: str
    anon_key: str


def _read_workspace_files(ws: Path, max_files: int = 120) -> Dict[str, str]:
    files: Dict[str, str] = {}
    count = 0
    for p in sorted(ws.rglob("*")):
        if count >= max_files:
            break
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in TEXT_EXTS or p.name.startswith(".env") or p.name in ("Dockerfile", "Makefile"):
            if p.stat().st_size <= 250_000:
                rel = str(p.relative_to(ws)).replace("\\", "/")
                files[rel] = p.read_text(encoding="utf-8", errors="replace")
                count += 1
    return files


def _ensure_default_projects() -> None:
    WORKSPACES_STORE.mkdir(parents=True, exist_ok=True)
    if not DEMO_WORKSPACE_DIR.exists() and DEMO_TEMPLATE_DIR.exists():
        shutil.copytree(DEMO_TEMPLATE_DIR, DEMO_WORKSPACE_DIR)

    if "vibebazaar-india" not in _PROJECT_META and DEMO_WORKSPACE_DIR.exists():
        _PROJECT_META["vibebazaar-india"] = {
            "id": "vibebazaar-india",
            "name": "VibeBazaar India (D2C + B2B Marketplace)",
            "source_type": "reference",
            "source_label": "vibebazaar-india · Next.js + FastAPI + Supabase + Razorpay",
            "workspace_path": str(DEMO_WORKSPACE_DIR),
            "template_path": str(DEMO_TEMPLATE_DIR),
            "created_at": time.time(),
        }
        # Load any previously imported workspaces from disk
        for sub in sorted(WORKSPACES_STORE.iterdir()):
            meta_f = sub / "meta.json"
            if sub.is_dir() and meta_f.exists():
                try:
                    m = json.loads(meta_f.read_text(encoding="utf-8"))
                    pid = m["id"]
                    if pid not in _PROJECT_META and Path(m["workspace_path"]).exists():
                        _PROJECT_META[pid] = m
                except Exception:
                    pass


def _get_or_scan_project(project_id: str) -> tuple[Dict[str, Any], ScanAndHealReport]:
    _ensure_default_projects()
    meta = _PROJECT_META.get(project_id)
    if not meta:
        raise HTTPException(status_code=404, detail=f"Project '{project_id}' not found.")
    ws = Path(meta["workspace_path"])
    if not ws.exists():
        raise HTTPException(status_code=404, detail="Workspace directory missing on disk.")
    if project_id not in _PROJECT_REPORTS:
        _PROJECT_REPORTS[project_id] = scan_and_heal(ws, auto_heal=False)
    return meta, _PROJECT_REPORTS[project_id]


def _normalize_github_url(raw: str) -> tuple[str, str]:
    s = raw.strip()
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", s):
        s = f"https://github.com/{s}"
    parsed = urlparse(s)
    if parsed.scheme not in ("http", "https") or parsed.netloc.lower() not in ("github.com", "www.github.com"):
        raise HTTPException(status_code=400, detail="Please enter a valid public GitHub URL (https://github.com/owner/repo).")
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        raise HTTPException(status_code=400, detail="GitHub URL must include owner and repository name.")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not re.match(r"^[A-Za-z0-9_.-]+$", owner) or not re.match(r"^[A-Za-z0-9_.-]+$", repo):
        raise HTTPException(status_code=400, detail="Invalid characters in GitHub owner/repository.")
    return f"https://github.com/{owner}/{repo}.git", f"{owner}/{repo}"


# ==================== MULTI-WORKSPACE PROJECT ENDPOINTS ====================


@app.get("/api/projects")
def api_list_projects() -> Dict[str, Any]:
    _ensure_default_projects()
    items: List[Dict[str, Any]] = []
    for pid, meta in _PROJECT_META.items():
        ws = Path(meta["workspace_path"])
        if not ws.exists():
            continue
        rep = _PROJECT_REPORTS.get(pid) or scan_and_heal(ws, auto_heal=False)
        _PROJECT_REPORTS[pid] = rep
        score = compute_security_score(rep)
        active_cnt = (
            rep.summary.get("actionable_after", 0)
            if rep.mode == "auto_heal"
            else rep.summary.get("actionable_before", 0)
        )
        items.append(
            {
                "id": pid,
                "name": meta["name"],
                "source_type": meta["source_type"],
                "source_label": meta["source_label"],
                "security_score": score,
                "mode": rep.mode,
                "actionable_open": active_cnt,
                "verified_fixed": rep.summary.get("verified_fixed_count", 0),
                "abstained": rep.summary.get("abstained_policy_count", 0),
                "scan_latency_ms": rep.scan_latency_ms,
                "node_count": len(rep.nodes),
            }
        )
    return {"projects": items}


@app.post("/api/projects/github")
def api_import_github_repo(req: GitHubImportRequest) -> Dict[str, Any]:
    _ensure_default_projects()
    clone_url, slug = _normalize_github_url(req.repo_url)
    pid = f"gh-{slug.lower().replace('/', '-')}-{uuid.uuid4().hex[:6]}"
    proj_root = WORKSPACES_STORE / pid
    clone_dest = proj_root / "raw_clone"
    ws_dest = proj_root / "workspace"
    snap_dest = proj_root / "initial_snapshot"
    proj_root.mkdir(parents=True, exist_ok=True)

    cmd = ["git", "clone", "--depth", "1", "--single-branch"]
    if req.branch and re.match(r"^[A-Za-z0-9_./-]+$", req.branch.strip()):
        cmd.extend(["--branch", req.branch.strip()])
    cmd.extend([clone_url, str(clone_dest)])

    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=35, env=env, check=False)
    except subprocess.TimeoutExpired:
        shutil.rmtree(proj_root, ignore_errors=True)
        raise HTTPException(status_code=408, detail="Git clone timed out after 35s. Try a smaller repo or subpath.")

    if proc.returncode != 0 or not clone_dest.exists():
        err_msg = (proc.stderr or proc.stdout or "Repository not found or private.").strip().splitlines()[-1]
        shutil.rmtree(proj_root, ignore_errors=True)
        raise HTTPException(status_code=400, detail=f"Git clone failed: {err_msg}")

    # Remove .git metadata & optionally narrow to subpath
    shutil.rmtree(clone_dest / ".git", ignore_errors=True)
    src_dir = clone_dest
    if req.subpath:
        clean_sub = req.subpath.strip("/")
        cand = (clone_dest / clean_sub).resolve()
        if not str(cand).startswith(str(clone_dest.resolve())) or not cand.is_dir():
            shutil.rmtree(proj_root, ignore_errors=True)
            raise HTTPException(status_code=400, detail=f"Subpath '{req.subpath}' not found inside repository.")
        src_dir = cand

    shutil.copytree(src_dir, ws_dest, ignore=shutil.ignore_patterns("node_modules", ".git", ".next", "dist", "build"))
    shutil.copytree(ws_dest, snap_dest)
    shutil.rmtree(clone_dest, ignore_errors=True)

    meta = {
        "id": pid,
        "name": slug + (f" ({req.subpath.strip('/')})" if req.subpath else ""),
        "source_type": "github",
        "source_label": f"github.com/{slug}",
        "workspace_path": str(ws_dest),
        "template_path": str(snap_dest),
        "created_at": time.time(),
    }
    (proj_root / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    _PROJECT_META[pid] = meta

    report = scan_and_heal(ws_dest, auto_heal=False)
    _PROJECT_REPORTS[pid] = report
    return _serialize_project_detail(pid, meta, report)


@app.post("/api/projects/upload-zip")
async def api_upload_zip(
    file: UploadFile = File(...),
    project_name: Optional[str] = Form(default=None),
) -> Dict[str, Any]:
    _ensure_default_projects()
    raw_bytes = await file.read()
    if len(raw_bytes) > 35 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="ZIP archive exceeds 35 MB limit.")

    base_label = (project_name or (file.filename or "uploaded-project").removesuffix(".zip")).strip() or "uploaded-repo"
    safe_slug = re.sub(r"[^a-z0-9-]+", "-", base_label.lower()).strip("-")[:28] or "zip"
    pid = f"zip-{safe_slug}-{uuid.uuid4().hex[:6]}"
    proj_root = WORKSPACES_STORE / pid
    extract_raw = proj_root / "raw_zip"
    ws_dest = proj_root / "workspace"
    snap_dest = proj_root / "initial_snapshot"
    extract_raw.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                if any(part in SKIP_DIRS for part in Path(member.filename).parts):
                    continue
                target_path = (extract_raw / member.filename).resolve()
                if os.path.commonpath([str(extract_raw.resolve()), str(target_path)]) != str(extract_raw.resolve()):
                    raise HTTPException(status_code=400, detail="Blocked unsafe Zip-Slip path traversal entry.")
                target_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src_f, target_path.open("wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)
    except zipfile.BadZipFile:
        shutil.rmtree(proj_root, ignore_errors=True)
        raise HTTPException(status_code=400, detail="Uploaded file is not a valid .zip archive.")

    # Unwrap single top-level directory if present
    top_entries = [p for p in extract_raw.iterdir() if p.name != "__MACOSX"]
    root_src = top_entries[0] if len(top_entries) == 1 and top_entries[0].is_dir() else extract_raw
    shutil.copytree(root_src, ws_dest)
    shutil.copytree(ws_dest, snap_dest)
    shutil.rmtree(extract_raw, ignore_errors=True)

    meta = {
        "id": pid,
        "name": base_label,
        "source_type": "zip",
        "source_label": f"Uploaded Archive · {file.filename or 'project.zip'}",
        "workspace_path": str(ws_dest),
        "template_path": str(snap_dest),
        "created_at": time.time(),
    }
    (proj_root / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    _PROJECT_META[pid] = meta

    report = scan_and_heal(ws_dest, auto_heal=False)
    _PROJECT_REPORTS[pid] = report
    return _serialize_project_detail(pid, meta, report)


def _serialize_project_detail(pid: str, meta: Dict[str, Any], report: ScanAndHealReport) -> Dict[str, Any]:
    ws = Path(meta["workspace_path"])
    tpl = Path(meta["template_path"])
    files = _read_workspace_files(ws)
    before_files = _read_workspace_files(tpl) if tpl.exists() else files
    digest = compute_workspace_digest(ws)
    score = compute_security_score(report)
    breach = execute_live_exploit_suite(ws) if pid == "vibebazaar-india" else None
    return {
        "project": {
            "id": pid,
            "name": meta["name"],
            "source_type": meta["source_type"],
            "source_label": meta["source_label"],
            "security_score": score,
            "digest": digest,
        },
        "report": report.model_dump(),
        "files": files,
        "before_files": before_files,
        "breach": breach,
    }


@app.get("/api/projects/{project_id}")
def api_get_project(project_id: str) -> Dict[str, Any]:
    meta, report = _get_or_scan_project(project_id)
    return _serialize_project_detail(project_id, meta, report)


@app.post("/api/projects/{project_id}/heal")
def api_heal_project(project_id: str) -> Dict[str, Any]:
    meta, _ = _get_or_scan_project(project_id)
    ws = Path(meta["workspace_path"])
    report = scan_and_heal(ws, auto_heal=True, allow_slm=True)
    _PROJECT_REPORTS[project_id] = report
    return _serialize_project_detail(project_id, meta, report)


@app.post("/api/projects/{project_id}/heal-stream")
def api_heal_project_stream(project_id: str) -> StreamingResponse:
    meta, _ = _get_or_scan_project(project_id)
    ws = Path(meta["workspace_path"])
    ev_queue: queue.Queue[Optional[Dict[str, Any]]] = queue.Queue()

    def _worker() -> None:
        try:
            rep = scan_and_heal(
                ws,
                auto_heal=True,
                allow_slm=True,
                on_event=lambda ev: ev_queue.put({"type": "progress", "event": ev}),
            )
            _PROJECT_REPORTS[project_id] = rep
            full_state = _serialize_project_detail(project_id, meta, rep)
            ev_queue.put({"type": "complete", "payload": full_state})
        except Exception as exc:
            ev_queue.put({"type": "error", "message": str(exc)})
        finally:
            ev_queue.put(None)

    threading.Thread(target=_worker, daemon=True).start()

    def _gen() -> Iterator[bytes]:
        while True:
            item = ev_queue.get()
            if item is None:
                break
            yield (json.dumps(item) + "\n").encode("utf-8")

    return StreamingResponse(_gen(), media_type="application/x-ndjson")


@app.post("/api/projects/{project_id}/reset")
def api_reset_project(project_id: str) -> Dict[str, Any]:
    meta, _ = _get_or_scan_project(project_id)
    ws = Path(meta["workspace_path"])
    tpl = Path(meta["template_path"])
    if not tpl.exists():
        raise HTTPException(status_code=400, detail="Initial baseline snapshot unavailable for this project.")
    if ws.exists():
        shutil.rmtree(ws)
    shutil.copytree(tpl, ws)
    report = scan_and_heal(ws, auto_heal=False)
    _PROJECT_REPORTS[project_id] = report
    return _serialize_project_detail(project_id, meta, report)


@app.get("/api/projects/{project_id}/export/patch")
def api_export_patch(project_id: str) -> Response:
    _, report = _get_or_scan_project(project_id)
    patch_txt = build_git_patch(report.patches)
    return Response(
        content=patch_txt,
        media_type="text/x-diff; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="vibearmor-{project_id}.patch"'},
    )


@app.get("/api/projects/{project_id}/export/zip")
def api_export_zip(project_id: str) -> Response:
    meta, _ = _get_or_scan_project(project_id)
    zip_bytes = build_workspace_zip(Path(meta["workspace_path"]))
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{project_id}-healed.zip"'},
    )


@app.get("/api/projects/{project_id}/export/certificate")
def api_export_certificate(project_id: str) -> HTMLResponse:
    meta, report = _get_or_scan_project(project_id)
    digest = compute_workspace_digest(Path(meta["workspace_path"]))
    cert_html = build_audit_certificate_html(meta["name"], report, digest)
    return HTMLResponse(content=cert_html)


# ==================== LIVE EXPLOIT LAB & SUPABASE AUDITOR ====================


@app.post("/api/demo/exploit")
def api_demo_custom_exploit(req: ExploitProbeRequest) -> Dict[str, Any]:
    _ensure_default_projects()
    return execute_live_exploit_suite(
        DEMO_WORKSPACE_DIR,
        sqli_payload=req.sqli_payload,
        caller_role=req.caller_role,
        caller_uid=req.caller_uid,
        razorpay_order_id=req.razorpay_order_id,
        razorpay_payment_id=req.razorpay_payment_id,
        razorpay_signature=req.razorpay_signature,
    )


@app.post("/api/supabase-live/audit")
def api_supabase_live_audit(req: SupabaseLiveAuditRequest) -> Dict[str, Any]:
    """Read-only live Supabase PostgREST OpenAPI exposure auditor (zero mutations)."""
    base_url = req.supabase_url.strip().rstrip("/")
    key = req.anon_key.strip()
    if not base_url.startswith("https://") or ".supabase.co" not in base_url:
        raise HTTPException(status_code=400, detail="Enter a valid https://<project-ref>.supabase.co URL.")
    if len(key) < 20:
        raise HTTPException(status_code=400, detail="Provide a valid Supabase anon / publishable API key.")

    headers = {"apikey": key, "Authorization": f"Bearer {key}"}
    t0 = time.perf_counter()
    try:
        resp = httpx.get(f"{base_url}/rest/v1/", headers=headers, timeout=8.0)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach Supabase PostgREST endpoint: {exc}")

    if resp.status_code != 200:
        raise HTTPException(status_code=400, detail=f"PostgREST returned HTTP {resp.status_code}. Check URL and anon key.")

    spec = resp.json()
    definitions = spec.get("definitions", {}) or {}
    audited_tables: List[Dict[str, Any]] = []
    generated_sql: List[str] = []

    for tname, schema_def in list(definitions.items())[:25]:
        props: Dict[str, Any] = schema_def.get("properties", {}) or {}
        cols = list(props.keys())
        pii_cols = [c for c in cols if c.lower() in DPDP_PII_PATTERNS or any(p in c.lower() for p in ("phone", "pan", "aadhaar", "email", "address"))]
        owner_col = next((c for c in ("user_id", "owner_id", "customer_id", "author_id", "profile_id") if c in cols), None)

        # Safe read-only `limit=1` probe to check if anon receives 200 with data
        anon_readable = False
        sample_count = 0
        try:
            r_tbl = httpx.get(f"{base_url}/rest/v1/{tname}?select=*&limit=2", headers=headers, timeout=4.0)
            if r_tbl.status_code == 200 and isinstance(r_tbl.json(), list):
                anon_readable = True
                sample_count = len(r_tbl.json())
        except Exception:
            pass

        risk = "SAFE"
        if anon_readable and sample_count > 0 and pii_cols:
            risk = "CRITICAL"
        elif anon_readable and pii_cols:
            risk = "HIGH"
        elif anon_readable and owner_col:
            risk = "MEDIUM"

        if risk in ("CRITICAL", "HIGH", "MEDIUM"):
            guard = f"((select auth.uid()) = {owner_col})" if owner_col else "((select auth.uid()) IS NOT NULL)"
            generated_sql.append(
                f"ALTER TABLE public.{tname} ENABLE ROW LEVEL SECURITY;\n"
                f'CREATE POLICY "vibearmor_{tname}_iso" ON public.{tname} FOR ALL TO authenticated USING ({guard}) WITH CHECK ({guard});'
            )

        audited_tables.append(
            {
                "table": tname,
                "columns": cols[:12],
                "dpdp_pii_columns": pii_cols,
                "owner_column": owner_col,
                "anon_endpoint_open": anon_readable,
                "anon_rows_visible": sample_count,
                "risk": risk,
            }
        )

    return {
        "supabase_url": base_url,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "tables_discovered": len(audited_tables),
        "tables": audited_tables,
        "recommended_rls_migration": "\n\n".join(generated_sql) if generated_sql else "-- All inspected PostgREST endpoints appear restricted.",
    }


# ==================== BACKWARDS-COMPATIBLE ENDPOINTS ====================


@app.get("/api/health")
def api_health() -> Dict[str, Any]:
    _ensure_default_projects()
    return {
        "status": "ok",
        "engine": "VibeArmor v2.0",
        "team": "NeXGen Coder's (Syed Suhail, Alam Nawaz Sha, Vivek Gowda)",
        "slm": get_slm_status(),
        "demo_workspace_ready": DEMO_WORKSPACE_DIR.exists(),
        "eval_results_ready": EVAL_RESULTS_PATH.exists(),
    }


@app.get("/api/demo/state")
def api_demo_state() -> Dict[str, Any]:
    meta, report = _get_or_scan_project("vibebazaar-india")
    return _serialize_project_detail("vibebazaar-india", meta, report)


@app.post("/api/demo/breach")
def api_demo_breach() -> Dict[str, Any]:
    _ensure_default_projects()
    return execute_live_exploit_suite(DEMO_WORKSPACE_DIR)


@app.post("/api/demo/heal")
def api_demo_heal() -> Dict[str, Any]:
    detail = api_heal_project("vibebazaar-india")
    detail["breach_after"] = detail["breach"]
    return detail


@app.post("/api/demo/reset")
def api_demo_reset() -> Dict[str, Any]:
    detail = api_reset_project("vibebazaar-india")
    detail["status"] = "reset_complete"
    return detail


@app.post("/api/sandbox/analyze")
def api_sandbox_analyze(req: SandboxRequest) -> Dict[str, Any]:
    if not req.files:
        raise HTTPException(status_code=400, detail="Provide at least one file to analyze.")
    with tempfile.TemporaryDirectory(prefix="vibearmor_sandbox_") as tmp:
        root = Path(tmp)
        for sf in req.files:
            clean_rel = sf.path.lstrip("/").replace("..", "_")
            dest = root / clean_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(sf.content, encoding="utf-8")

        report = scan_and_heal(root, auto_heal=req.auto_heal, allow_slm=req.allow_slm)
        after_files = _read_workspace_files(root)
        return {
            "report": report.model_dump(),
            "after_files": after_files,
            "git_patch": build_git_patch(report.patches),
            "security_score": compute_security_score(report),
        }


@app.get("/api/eval/results")
def api_eval_results() -> JSONResponse:
    if not EVAL_RESULTS_PATH.exists():
        raise HTTPException(status_code=404, detail="Benchmark results not generated yet.")
    data = json.loads(EVAL_RESULTS_PATH.read_text(encoding="utf-8"))
    return JSONResponse(content=data)


# Mount compiled VibeArmor Studio SPA
if (STATIC_UI_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(STATIC_UI_DIR / "assets")), name="studio-assets")


@app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
def serve_studio_spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API route not found")
    candidate = STATIC_UI_DIR / full_path
    if full_path and candidate.exists() and candidate.is_file():
        return FileResponse(str(candidate))
    index_html = STATIC_UI_DIR / "index.html"
    if index_html.exists():
        return FileResponse(str(index_html))
    return JSONResponse({"message": "VibeArmor API v2.0 running.", "docs": "/docs"})
