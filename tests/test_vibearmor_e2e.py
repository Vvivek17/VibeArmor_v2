"""Comprehensive End-to-End Automated Test Suite for VibeArmor (10 Full-Stack Verification Suites)."""

from __future__ import annotations

import io
import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient

from core.engine import scan_and_heal
from core.interfaces.api import _PROJECT_META, _PROJECT_REPORTS, app
from core.interfaces.cli import main as cli_main
from core.interfaces.mcp_server import vibearmor_heal_snippet, vibearmor_scan
from core.models import FileEdit, RemediationStatus
from core.verifier.gate1_compile import run_gate1_compile


class TestVibeArmorEndToEnd(unittest.TestCase):
    def test_01_clean_fast_path_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "01.sql").write_text(
                "CREATE TABLE public.products (id UUID PRIMARY KEY, title TEXT, price_inr INT);\n"
                "ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;\n"
                'CREATE POLICY "pub_select" ON public.products FOR SELECT USING (true);\n',
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "sb.ts").write_text(
                '"use client";\n'
                'export const ANON = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJhbm9uIn0.safe";\n',
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text("pytest-cov==2.10.0\n", encoding="utf-8")
            (root / "app.py").write_text(
                "import sqlite3\n"
                "def safe_q(uid: str):\n"
                "    c = sqlite3.connect(':memory:')\n"
                "    return c.execute('SELECT 1 WHERE ? = ?', (uid, uid)).fetchall()\n",
                encoding="utf-8",
            )

            rep = scan_and_heal(root, auto_heal=False)
            self.assertEqual(rep.summary["actionable_before"], 0)
            self.assertEqual(rep.llm_calls_made, 0)
            self.assertLess(rep.scan_latency_ms, 180.0)
            self.assertEqual(rep.summary["unreachable_info_filtered"], 1)

    def test_02_rls_vacuous_dpdp_and_fk_slm_synthesis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mig = root / "supabase" / "migrations" / "01.sql"
            mig.parent.mkdir(parents=True)
            mig.write_text(
                "CREATE TABLE public.orders (id UUID PRIMARY KEY, user_id UUID NOT NULL, pan_number TEXT);\n"
                "ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\n"
                'CREATE POLICY "open_vibe" ON public.orders FOR ALL USING (true);\n'
                "CREATE TABLE public.order_items (id UUID PRIMARY KEY, order_id UUID REFERENCES public.orders(id));\n",
                encoding="utf-8",
            )
            rep = scan_and_heal(root, auto_heal=True, allow_slm=True)
            self.assertEqual(rep.summary["actionable_before"], 2)
            self.assertEqual(rep.summary["actionable_after"], 0)
            self.assertEqual(rep.summary["verified_fixed_count"], 2)
            healed_sql = mig.read_text(encoding="utf-8")
            self.assertIn("auth.uid()", healed_sql)

    def test_03_zero_trust_auto_bff_secret_relocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            comp = root / "src" / "components" / "Chat.tsx"
            comp.parent.mkdir(parents=True)
            secret = "sk-proj-UnitTestAutoBffLiveSecretKey998877665544"
            comp.write_text(
                f'"use client";\nconst K = "{secret}";\n'
                'export const run = () => fetch("https://api.openai.com/v1/chat/completions", { method: "POST", headers: { Authorization: `Bearer ${K}` } });\n',
                encoding="utf-8",
            )
            rep = scan_and_heal(root, auto_heal=True)
            self.assertEqual(rep.summary["actionable_after"], 0)
            self.assertNotIn(secret, comp.read_text(encoding="utf-8"))
            self.assertIn("/api/vibearmor/openai", comp.read_text(encoding="utf-8"))
            bff = (root / "src" / "app" / "api" / "vibearmor" / "openai" / "route.ts").read_text(encoding="utf-8")
            self.assertIn("verifyCallerSession", bff)
            self.assertIn("checkRateLimit", bff)
            self.assertIn("VIBEARMOR_CSRF_ORIGIN_BLOCKED", bff)
            self.assertIn(secret, (root / ".env.local").read_text(encoding="utf-8"))

    def test_04_razorpay_hmac_and_sqli_closed_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            api_py = root / "checkout.py"
            api_py.write_text(
                "import sqlite3\nfrom fastapi import FastAPI, Request\napp = FastAPI()\n"
                "def get_order(oid: str):\n"
                "    c = sqlite3.connect(':memory:')\n"
                "    return c.execute(f\"SELECT * FROM t WHERE id = '{oid}'\").fetchall()\n\n"
                "@app.post('/rzp')\n"
                "async def rzp_cb(request: Request):\n"
                "    payload = await request.json()\n"
                "    payment_id = payload.get('razorpay_payment_id', '')\n"
                "    if payment_id:\n"
                "        return {'status': 'PAID'}\n",
                encoding="utf-8",
            )
            rep = scan_and_heal(root, auto_heal=True)
            self.assertEqual(rep.summary["actionable_after"], 0)
            after_py = api_py.read_text(encoding="utf-8")
            self.assertIn("hmac.compare_digest", after_py)
            self.assertIn("WHERE id = ?", after_py)

    def test_05_supply_chain_slopsquat_and_cve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "package.json"
            pkg.write_text(
                json.dumps({"name": "demo", "dependencies": {"axios": "0.21.1", "supabase-auth-helper-ai": "^1.0.0"}}),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "api.ts").write_text('import axios from "axios"; export const a = axios;\n', encoding="utf-8")
            rep = scan_and_heal(root, auto_heal=True)
            self.assertEqual(rep.summary["actionable_after"], 0)
            updated = json.loads(pkg.read_text(encoding="utf-8"))["dependencies"]
            self.assertNotIn("supabase-auth-helper-ai", updated)
            self.assertTrue(updated["axios"].startswith("^1.7"))

    def test_06_honest_policy_abstention_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "schema.sql").write_text(
                "CREATE TABLE public.approvals (id UUID PRIMARY KEY, org_id UUID, required_role TEXT, approval_limit_inr INT);\n",
                encoding="utf-8",
            )
            (root / "reflect.py").write_text(
                "def dispatch(ctrl: object, action: str):\n    return getattr(ctrl, action)()\n",
                encoding="utf-8",
            )
            rep = scan_and_heal(root, auto_heal=True)
            self.assertEqual(len(rep.abstentions), 2)
            self.assertTrue(all(p.status == RemediationStatus.ABSTAINED for p in rep.patches))

    def test_07_gate1_rollback_on_syntax_failure(self) -> None:
        bad_edit = FileEdit(
            file_path="broken.py",
            before_content="def ok():\n    return 1\n",
            after_content="def broken(:\n    return 1\n",
            unified_diff="",
        )
        g1 = run_gate1_compile([bad_edit])
        self.assertFalse(g1.passed)
        self.assertIn("SyntaxError", g1.summary)

    def test_08_cli_init_and_guard_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc_init = cli_main(["init", tmp])
            self.assertEqual(rc_init, 0)
            self.assertTrue((Path(tmp) / ".git" / "hooks" / "pre-commit").exists())
            self.assertTrue((Path(tmp) / ".cursor" / "mcp.json").exists())
            rc_guard = cli_main(["guard", tmp])
            self.assertEqual(rc_guard, 0)

    def test_09_mcp_tools_integration(self) -> None:
        res_json = vibearmor_heal_snippet(
            "vuln.py",
            "import yaml\ndef load_cfg(s: str):\n    return yaml.load(s)\n",
        )
        parsed = json.loads(res_json)
        self.assertIn("yaml.safe_load", parsed["healed_content"])

        with tempfile.TemporaryDirectory() as tmp:
            scan_out = json.loads(vibearmor_scan(tmp))
            self.assertTrue(scan_out["clean_fast_path"])

    def test_10_fastapi_studio_and_demo_arena_cycle(self) -> None:
        client = TestClient(app)

        r_root = client.get("/")
        self.assertEqual(r_root.status_code, 200)
        self.assertIn("VibeArmor", r_root.text)

        r_health = client.get("/api/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.json()["status"], "ok")

        # 1. Reset demo to vulnerable baseline
        r_reset = client.post("/api/demo/reset")
        self.assertEqual(r_reset.status_code, 200)
        self.assertFalse(r_reset.json()["breach"]["all_blocked"])

        # 2. Heal all VibeBazaar vulnerabilities via closed-loop API
        r_heal = client.post("/api/demo/heal")
        self.assertEqual(r_heal.status_code, 200)
        heal_data = r_heal.json()
        self.assertEqual(heal_data["report"]["summary"]["verified_fixed_count"], 10)
        self.assertEqual(heal_data["report"]["summary"]["broken_builds"], 0)
        self.assertTrue(heal_data["breach_after"]["all_blocked"])
        self.assertEqual(heal_data["breach_after"]["blocked_count"], 4)

        # 3. Test Judge Paste Sandbox API
        r_sb = client.post(
            "/api/sandbox/analyze",
            json={
                "files": [{"path": "demo.py", "content": "import pickle\ndef f(b: bytes):\n    return pickle.loads(b)\n"}],
                "auto_heal": True,
                "allow_slm": True,
            },
        )
        self.assertEqual(r_sb.status_code, 200)
        self.assertEqual(r_sb.json()["report"]["summary"]["actionable_after"], 0)

        # 4. Verify empirical benchmark endpoint
        r_eval = client.get("/api/eval/results")
        self.assertEqual(r_eval.status_code, 200)
        self.assertEqual(r_eval.json()["datasets"]["total_evaluated_cases"], 64)

        # 5. Leave VibeBazaar demo cleanly reset at vulnerable baseline for interactive UI demo!
        client.post("/api/demo/reset")

    def test_11_live_github_clone_and_scan(self) -> None:
        client = TestClient(app)
        r_gh = client.post(
            "/api/projects/github",
            json={"repo_url": "https://github.com/suhail-m01/NeXGen-Coders-RAG"},
        )
        self.assertEqual(r_gh.status_code, 200)
        payload = r_gh.json()
        pid = payload["project"]["id"]
        self.assertTrue(pid.startswith("gh-"))
        self.assertGreater(len(payload["files"]), 0)
        _PROJECT_META.pop(pid, None)
        _PROJECT_REPORTS.pop(pid, None)
        shutil.rmtree(PROJECT_ROOT / "workspaces_store" / pid, ignore_errors=True)

    def test_12_zip_upload_ndjson_stream_and_exports(self) -> None:
        client = TestClient(app)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "app/db.py",
                "import sqlite3\ndef q(u: str):\n    c = sqlite3.connect(':memory:')\n    return c.execute(f\"SELECT * FROM users WHERE name = '{u}'\").fetchall()\n",
            )
            zf.writestr(
                "supabase/migrations/01.sql",
                "CREATE TABLE public.secrets_tbl (id UUID PRIMARY KEY, user_id UUID, phone TEXT);\n",
            )
        buf.seek(0)

        r_up = client.post(
            "/api/projects/upload-zip",
            files={"file": ("vibe-test.zip", buf.getvalue(), "application/zip")},
        )
        self.assertEqual(r_up.status_code, 200)
        pid = r_up.json()["project"]["id"]

        # Stream heal via NDJSON
        r_stream = client.post(f"/api/projects/{pid}/heal-stream")
        self.assertEqual(r_stream.status_code, 200)
        lines = [json.loads(ln) for ln in r_stream.text.splitlines() if ln.strip()]
        self.assertTrue(any(m["type"] == "progress" for m in lines))
        self.assertTrue(any(m["type"] == "complete" for m in lines))

        # Test exports: .patch, .zip, and DPDP certificate HTML
        r_patch = client.get(f"/api/projects/{pid}/export/patch")
        self.assertEqual(r_patch.status_code, 200)
        self.assertIn("diff --git", r_patch.text)

        r_zip = client.get(f"/api/projects/{pid}/export/zip")
        self.assertEqual(r_zip.status_code, 200)
        self.assertGreater(len(r_zip.content), 100)

        r_cert = client.get(f"/api/projects/{pid}/export/certificate")
        self.assertEqual(r_cert.status_code, 200)
        self.assertIn("DPDP Act 2023 Verification Certificate", r_cert.text)

        _PROJECT_META.pop(pid, None)
        _PROJECT_REPORTS.pop(pid, None)
        shutil.rmtree(PROJECT_ROOT / "workspaces_store" / pid, ignore_errors=True)

    def test_13_custom_live_sqlite_union_injection_and_razorpay_probe(self) -> None:
        client = TestClient(app)
        client.post("/api/demo/reset")

        # Custom UNION SQLi dumps PAN numbers before healing
        r_before = client.post(
            "/api/demo/exploit",
            json={
                "sqli_payload": "' UNION SELECT id, customer_name, amount_inr, pan_number FROM customer_orders --",
                "caller_role": "anon",
            },
        )
        self.assertEqual(r_before.status_code, 200)
        taint_before = next(a for a in r_before.json()["attacks"] if a["id"] == "breach_sqli_razorpay")
        self.assertFalse(taint_before["blocked"])
        self.assertGreaterEqual(taint_before["sqli_rows_dumped"], 3)

        # Heal and re-run exact same UNION SQLi -> 0 rows dumped!
        client.post("/api/demo/heal")
        r_after = client.post(
            "/api/demo/exploit",
            json={
                "sqli_payload": "' UNION SELECT id, customer_name, amount_inr, pan_number FROM customer_orders --",
                "caller_role": "anon",
            },
        )
        taint_after = next(a for a in r_after.json()["attacks"] if a["id"] == "breach_sqli_razorpay")
        self.assertTrue(taint_after["blocked"])
        self.assertEqual(taint_after["sqli_rows_dumped"], 0)

        # Reset baseline cleanly
        client.post("/api/demo/reset")


if __name__ == "__main__":
    unittest.main(verbosity=2)
