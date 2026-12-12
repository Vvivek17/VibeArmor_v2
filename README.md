# VibeArmor 🛡️

**Closed-Loop Neuro-Symbolic DevSecOps Engine for AI-Generated ("Vibe-Coded") Applications**  
*The Big Hack 2.0 · Track 03 (`R1: Vibe-coded and vulnerable`)*  
**Team `NeXGen Coder's`** — Syed Suhail · Alam Nawaz Sha · Vivek Gowda (*Presidency University, Bengaluru*)

---

## 1. Falsifiable Research Hypothesis

> *"Standalone static analyzers overwhelm vibe coders with unpatched single-file alerts, while raw full-file LLM repair introduces multi-second latency, syntax regressions, and blindness to cross-layer BaaS/payment flaws (`CVE-2025-48757`). We hypothesize that deterministic cross-layer AST/SQL/registry Minimal Security Slicing (MSS) cuts prompt context by >80%, enabling a grammar-constrained local open-weight coder model (`Qwen2.5-Coder`)—gated by compile and exploit-replay verification—to auto-remediate >85% of full-stack vulnerabilities with zero broken builds."*

---

## 2. Core Architecture (4 Pillars + 3-Gate Closed-Loop Verifier)

1. **Cross-Layer Property Graph (`core/graph/`)**
   - Unifies TypeScript/TSX (`tree-sitter`), Python (`ast`), PostgreSQL DDL/RLS (`sqlglot`), Live Supabase Cloud Drift (`pg_tables`/`pg_policies` vs. local `.sql`), `.env`, `package.json`, and `requirements.txt`.
2. **Four Cross-Layer Detectors & Remediators (`core/detectors/`, `core/remediators/`)**
   - **Pillar 1 (RLS, Cloud Drift & DPDP Act 2023):** Catches missing RLS, vacuous `USING (true)` policies (`CVE-2025-48757`), unpinned `SECURITY DEFINER` RPCs, unauthenticated mutating routes, and live Supabase dashboard drift — synthesizing owner/FK policies while respecting public read-only catalogs (`0` false positives).
   - **Pillar 2 (Secret Boundary & Zero-Trust Auto-BFF):** Distinguishes safe `SUPABASE_ANON_KEY` JWTs from `service_role` & private keys (`OpenAI`, `Anthropic`, `Razorpay`, `MSG91`), moves leaked client secrets to `.env.local`, and synthesizes a hardened `/api/vibearmor/[provider]/route.ts` proxy enforcing JWT/session auth, CSRF origin lock, 15 req/min rate limits, and 32KB payload caps.
   - **Pillar 3 (AST Taint & India Fintech Integrity):** Eliminates SQLi, OS Command Injection, `eval`/`exec`, unsafe YAML/Pickle deserialization, Path Traversal, XSS/SSTI, XXE, Open Redirect, SSRF, and **Razorpay ₹0 Fake Order Spoofing** (`hmac.compare_digest` HMAC-SHA256 verification).
   - **Pillar 4 (Supply-Chain Hallucinations & AST-Reachable CVEs):** Blocks `<72h` AI-hallucinated / slopsquatted / typosquatted packages before `postinstall` execution and bumps AST-reachable OSV CVEs while skipping unreachable dev dependencies (`INFO`).
3. **Minimal Security Slicer + Local `Qwen2.5-Coder` (`core/slicer/`, `core/remediators/slm_mss.py`)**
   - Compresses 500-line modules by **98.5%** (`3,749` → `56` tokens) and runs local `Qwen2.5-Coder` via `llama-cpp-python` GGUF or `Ollama` (`₹0` cloud API cost, zero code exfiltration).
   - Emits explicit **`ABSTAIN: NEEDS_POLICY_SPEC`** / **`NEEDS_ALLOWLIST_SPEC`** / **`NEEDS_BUSINESS_INVARIANT`** when multi-tenant roles, dynamic `getattr` reflection, or stateful races cannot be inferred safely from syntax.
4. **3-Gate Closed-Loop Safety Verifier (`core/verifier/`)**
   - **Gate 1:** Python bytecode/AST, TypeScript/JSX `tree-sitter`, `sqlglot` Postgres DDL, and JSON syntax compile gate.
   - **Gate 2:** Staged Cross-Layer Graph re-scan confirming target elimination and `0` new regressions.
   - **Gate 3:** Local sandbox exploit replay + legitimate user/checkout regression check (atomic rollback on any failure -> **`0` broken builds**).

---

## 3. Empirical Results (`eval/results.json`)

Evaluated across **64 total cases**: **`SecurityEval-30`** (external peer-reviewed academic dataset, `s2e-lab/SecurityEval`), **`VibeStack-28`** (`20` multi-file cross-layer apps + `8` hard-negative safe apps), and **`FailureModes-6`**:

| System | `SecurityEval-30` Recall | `VibeStack-20` Recall | Verified Auto-Fix % | Hard-Neg False Positives | Broken Builds | Median Latency |
|---|---:|---:|---:|---:|---:|---:|
| **Bandit + npm/pip Audit (SAST)** | `43.3%` | `20.0%` | `0.0%` | `12.5%` | `0.0%` | `166.7 ms` |
| **Zero-Shot Local Qwen (Full-File)** | `53.3%` | `25.0%` | `66.7%` | `25.0%` | `33.3%` | `8,227.3 ms` |
| **VibeArmor Symbolic-Only (No SLM)** | `83.3%` | `100.0%` | `84.0%` | `0.0%` | `0.0%` | `4.30 ms` |
| **VibeArmor Neuro-Symbolic (Full)** | **`83.3%`** | **`100.0%`** | **`88.0%`** | **`0.0%`** | **`0.0%`** | **`4.13 ms`** *(fast-path)* |

- **MSS Prompt Compression @ 500 lines:** **`98.5%`** (`3,749` tokens → `56` tokens)
- **Failure-Mode Boundary Abstention Accuracy:** **`100.0%`** (`6 / 6` safe abstentions, `0` unsafe hallucinated patches)

---

## 4. VibeArmor Studio v2.0 — Real-World Workflows

1. **Repositories & Import Hub:** Shallow-clone any public GitHub repository URL (`git clone --depth 1`) or drag-and-drop any `.zip` project archive (Lovable, Bolt.new, v0, Cursor) with Zip-Slip path-traversal protection.
2. **Interactive SVG Security Topology Canvas:** 4-swimlane cross-layer SVG property graph with cubic-Bézier dataflow edges (`Client Bundle -> API/Auto-BFF -> PostgreSQL RLS -> Supply-Chain`), security posture ring (`0–100`), and per-node DPDP/CWE inspector.
3. **3-Pane Split-Diff Code IDE & Live NDJSON Telemetry:** Real-time streaming heal console (`[PARSE] -> [DETECT] -> [SLICE] -> [SLM] -> [VERIFIED]`), synchronized side-by-side split diffs, ~25-line Minimal Security Slice (MSS) inspector, and 1-click exports:
   - `git apply`-ready **`.patch`** diff
   - Hardened **`.zip`** workspace archive
   - Printable HTML/PDF **DPDP Act 2023 & OWASP Verification Certificate**
4. **Live Executable Exploit Lab & Read-Only Supabase Auditor:** Genuinely executable in-memory SQLite + dynamic Python exploit runner (supporting custom `UNION` SQLi payloads, PostgREST `anon` vs. `authenticated` role switching, and Razorpay HMAC signature forgery checks) plus a non-destructive Live Supabase PostgREST URL + Anon Key exposure auditor.

---

## 5. Quickstart & Commands

```bash
# 1. One-command bootstrap (dependencies + local Qwen2.5-Coder GGUF + demo reset)
bash scripts/bootstrap.sh

# 2. Launch VibeArmor Studio Web UI & Live Breach Arena on 0.0.0.0:8000
vibearmor studio --host 0.0.0.0 --port 8000

# 3. CLI & Git Pre-Commit Guard
vibearmor init .
vibearmor scan vibebazaar-demo/workspace
vibearmor fix vibebazaar-demo/workspace
vibearmor guard . --auto-heal

# 4. Run Automated E2E Test Suite & Re-Run Empirical Benchmark
python3 -m unittest discover -s tests -v
python3 eval/run_eval.py
```
