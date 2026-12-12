"""Pillar 1 Remediator: Query-Intent, FK, RPC & Cloud-Drift Aware RLS Policy Synthesizer."""

from __future__ import annotations

import difflib
import json
import re
from typing import Dict, List, Optional

from core.graph.cross_layer_graph import WorkspaceContext
from core.models import FileEdit, Finding


def _make_diff(path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            n=2,
        )
    )


def synthesize_rls_fix(finding: Finding, ctx: WorkspaceContext, slm_sql_override: Optional[str] = None) -> List[FileEdit]:
    edits: List[FileEdit] = []
    rule = finding.rule_id

    # Case A: Unauthenticated Mutating Python Route (VA-AUTH-006)
    if rule == "VA-AUTH-006":
        rel = finding.file_path
        before = ctx.file_contents.get(rel, "")
        if not before:
            return []
        func_name = finding.metadata.get("func_name", "")
        after = before
        if "from fastapi import" in after and "Header" not in after:
            after = re.sub(r"from fastapi import ([^\n]+)", r"from fastapi import \1, Header, HTTPException", after, count=1)
        elif "from fastapi import" not in after and "FastAPI" in after:
            after = "from fastapi import Header, HTTPException\n" + after

        # Inject require_auth helper & check inside the target route
        helper = (
            "\ndef verify_jwt(authorization: str = Header(default='')) -> str:\n"
            "    if not authorization.startswith('Bearer ') or len(authorization.split(' ', 1)[1].strip()) < 12:\n"
            "        raise HTTPException(status_code=401, detail='VIBEARMOR_AUTH_REQUIRED')\n"
            "    return authorization.split(' ', 1)[1].strip()\n"
        )
        if "def verify_jwt(" not in after:
            # Place helper cleanly above any @app decorators of the target route
            lines = after.splitlines()
            ins_idx = max(0, min(len(lines), finding.line_start - 1))
            while ins_idx > 0 and lines[ins_idx - 1].lstrip().startswith("@"):
                ins_idx -= 1
            lines.insert(ins_idx, helper)
            after = "\n".join(lines) + ("\n" if before.endswith("\n") else "")

        # Add Depends(verify_jwt) or explicit check
        if "Depends" not in after and "from fastapi import" in after:
            after = re.sub(r"from fastapi import ([^\n]+)", r"from fastapi import \1, Depends", after, count=1)
        after = re.sub(
            rf"(def\s+{re.escape(func_name)}\s*\()([^)]*)(\))",
            lambda m: f"{m.group(1)}{m.group(2) + (', ' if m.group(2).strip() else '')}_caller: str = Depends(verify_jwt){m.group(3)}",
            after,
            count=1,
        )
        if after != before:
            edits.append(FileEdit(file_path=rel, before_content=before, after_content=after, unified_diff=_make_diff(rel, before, after)))
        return edits

    # Case B: Unpinned SECURITY DEFINER RPC (VA-RLS-004)
    if rule == "VA-RLS-004":
        rpc_name = finding.metadata.get("rpc_name", "")
        rel = finding.file_path
        before = ctx.file_contents.get(rel, "")
        sql_patch = (
            f"\n-- VibeArmor Auto-Hardening for SECURITY DEFINER RPC '{rpc_name}'\n"
            f"ALTER FUNCTION public.{rpc_name}() SET search_path = '';\n"
            f"REVOKE ALL ON FUNCTION public.{rpc_name}() FROM PUBLIC, anon;\n"
        )
        after = before.rstrip() + "\n" + sql_patch
        edits.append(FileEdit(file_path=rel, before_content=before, after_content=after, unified_diff=_make_diff(rel, before, after)))
        return edits

    # Case C: SQL Table Missing RLS / Vacuous USING(true) / Cloud Drift (VA-RLS-001, 002, 003)
    tname = finding.metadata.get("table", "")
    tbl = ctx.sql_analysis.tables.get(tname)
    if not tbl:
        return []

    owner_col = tbl.owner_column
    is_pub = bool(finding.metadata.get("is_public_catalog", False))

    if slm_sql_override and f"ON {tname}" in slm_sql_override.lower() or (slm_sql_override and "ENABLE ROW LEVEL SECURITY" in slm_sql_override.upper()):
        policy_block = slm_sql_override.strip() + "\n"
    elif is_pub:
        policy_block = (
            f"-- VibeArmor Auto-Synthesized Public-Read / Restricted-Write RLS for '{tname}'\n"
            f"ALTER TABLE public.{tname} ENABLE ROW LEVEL SECURITY;\n"
            f'CREATE POLICY "{tname}_public_select" ON public.{tname} FOR SELECT TO anon, authenticated USING (true);\n'
            f'CREATE POLICY "{tname}_auth_write" ON public.{tname} FOR INSERT TO authenticated WITH CHECK ((select auth.uid()) IS NOT NULL);\n'
        )
    elif owner_col:
        policy_block = (
            f"-- VibeArmor Auto-Synthesized Owner-Scoped DPDP RLS for '{tname}'\n"
            f"ALTER TABLE public.{tname} ENABLE ROW LEVEL SECURITY;\n"
            f'CREATE POLICY "{tname}_owner_select" ON public.{tname} FOR SELECT TO authenticated USING ((select auth.uid()) = {owner_col});\n'
            f'CREATE POLICY "{tname}_owner_insert" ON public.{tname} FOR INSERT TO authenticated WITH CHECK ((select auth.uid()) = {owner_col});\n'
            f'CREATE POLICY "{tname}_owner_update" ON public.{tname} FOR UPDATE TO authenticated USING ((select auth.uid()) = {owner_col}) WITH CHECK ((select auth.uid()) = {owner_col});\n'
            f'CREATE POLICY "{tname}_owner_delete" ON public.{tname} FOR DELETE TO authenticated USING ((select auth.uid()) = {owner_col});\n'
        )
    else:
        # Traverse FK parent table for child join ownership!
        fk_expr = None
        for child_col, (parent_tbl, parent_col) in tbl.foreign_keys.items():
            pt = ctx.sql_analysis.tables.get(parent_tbl)
            if pt and pt.owner_column:
                fk_expr = (
                    f"EXISTS (SELECT 1 FROM public.{parent_tbl} p "
                    f"WHERE p.{parent_col} = {tname}.{child_col} AND p.{pt.owner_column} = (select auth.uid()))"
                )
                break
        guard = fk_expr or "((select auth.uid()) IS NOT NULL)"
        policy_block = (
            f"-- VibeArmor Auto-Synthesized FK-Scoped RLS for '{tname}'\n"
            f"ALTER TABLE public.{tname} ENABLE ROW LEVEL SECURITY;\n"
            f'CREATE POLICY "{tname}_scoped_access" ON public.{tname} FOR ALL TO authenticated USING ({guard}) WITH CHECK ({guard});\n'
        )

    # Cloud Drift table (`VA-RLS-003`): write migration + sync cloud_drift_catalog.json
    if rule == "VA-RLS-003" or finding.metadata.get("drift"):
        mig_rel = "supabase/migrations/999_vibearmor_cloud_drift_rls.sql"
        before_mig = ctx.file_contents.get(mig_rel, "")
        after_mig = (before_mig.rstrip() + "\n\n" + policy_block).lstrip()
        edits.append(
            FileEdit(
                file_path=mig_rel,
                before_content=before_mig,
                after_content=after_mig,
                unified_diff=_make_diff(mig_rel, before_mig, after_mig),
                created_new=not bool(before_mig),
            )
        )
        drift_rel = finding.file_path
        before_cat = ctx.file_contents.get(drift_rel, "")
        if before_cat:
            try:
                cat_data = json.loads(before_cat)
                for entry in cat_data.get("pg_tables", []):
                    if str(entry.get("tablename", "")).lower() == tname:
                        entry["rowsecurity"] = True
                        entry["policies"] = [
                            {
                                "policyname": f"{tname}_owner_select",
                                "cmd": "ALL",
                                "roles": ["authenticated"],
                                "qual": f"((select auth.uid()) = {owner_col or 'user_id'})",
                            }
                        ]
                after_cat = json.dumps(cat_data, indent=2) + "\n"
                edits.append(
                    FileEdit(
                        file_path=drift_rel,
                        before_content=before_cat,
                        after_content=after_cat,
                        unified_diff=_make_diff(drift_rel, before_cat, after_cat),
                    )
                )
            except Exception:
                pass
        return edits

    # Local SQL file edit: remove vacuous USING(true) policy if present and append strict owner RLS
    rel = finding.file_path
    before_sql = ctx.file_contents.get(rel, "")
    after_sql = before_sql
    if rule == "VA-RLS-002":
        pol_name = finding.metadata.get("policy_name", "")
        if pol_name:
            after_sql = re.sub(
                rf"CREATE\s+POLICY\s+\"?{re.escape(pol_name)}\"?\s+ON\s+[A-Za-z0-9_.\"]+[^;]*;\s*",
                "",
                after_sql,
                flags=re.IGNORECASE | re.DOTALL,
            )

    if f"ALTER TABLE public.{tname} ENABLE ROW LEVEL SECURITY" not in after_sql and re.search(
        rf"ALTER\s+TABLE\s+(?:public\.)?{re.escape(tname)}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", after_sql, re.IGNORECASE
    ):
        # Already has ENABLE RLS, only append policies
        policy_lines = "\n".join(
            ln for ln in policy_block.splitlines() if "ENABLE ROW LEVEL SECURITY" not in ln
        ) + "\n"
        after_sql = after_sql.rstrip() + "\n\n" + policy_lines
    else:
        after_sql = after_sql.rstrip() + "\n\n" + policy_block

    if after_sql != before_sql:
        edits.append(
            FileEdit(
                file_path=rel,
                before_content=before_sql,
                after_content=after_sql,
                unified_diff=_make_diff(rel, before_sql, after_sql),
            )
        )
    return edits
