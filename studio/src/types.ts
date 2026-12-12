export interface SecurityNode {
  id: string;
  kind: "frontend_component" | "api_route" | "sql_table" | "sql_function" | "dependency" | "secret_token";
  label: string;
  file_path: string;
  line: number;
  status: "safe" | "vulnerable" | "healed" | "abstained";
  metadata: Record<string, unknown>;
}

export interface SecurityEdge {
  source: string;
  target: string;
  relation: string;
  risk: "safe" | "critical" | "high" | "healed";
  detail: string;
}

export interface Finding {
  id: string;
  pillar: "rls_dpdp" | "secret_boundary" | "taint_payment" | "supply_chain";
  rule_id: string;
  cwe: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  title: string;
  description: string;
  blast_radius: string;
  file_path: string;
  line_start: number;
  line_end: number;
  snippet: string;
  linked_files: string[];
  dpdp_pii_columns: string[];
  reachable: boolean;
  requires_policy_spec: boolean;
  abstention_reason?: string | null;
  metadata: Record<string, unknown>;
}

export interface MinimalSecuritySlice {
  finding_id: string;
  file_path: string;
  full_file_lines: number;
  slice_lines: number;
  full_file_tokens_est: number;
  slice_tokens_est: number;
  compression_pct: number;
  primary_slice: string;
  cross_layer_context: string;
  repair_strategy: string;
}

export interface FileEdit {
  file_path: string;
  before_content: string;
  after_content: string;
  unified_diff: string;
  created_new: boolean;
}

export interface GateCheck {
  gate_name: string;
  passed: boolean;
  latency_ms: number;
  summary: string;
  details: string[];
}

export interface PatchReport {
  finding_id: string;
  rule_id: string;
  pillar: string;
  status: "FIXED_VERIFIED" | "ABSTAINED" | "INFO_ONLY" | "ROLLBACK_ON_GATE_FAIL" | "UNPATCHED";
  strategy_used: string;
  slm_backend?: string | null;
  mss?: MinimalSecuritySlice | null;
  edits: FileEdit[];
  gates: GateCheck[];
  abstention_note?: string | null;
  repair_latency_ms: number;
}

export interface ScanAndHealReport {
  workspace: string;
  mode: string;
  clean_fast_path: boolean;
  scan_latency_ms: number;
  total_latency_ms: number;
  llm_calls_made: number;
  nodes: SecurityNode[];
  edges: SecurityEdge[];
  findings_before: Finding[];
  findings_after: Finding[];
  patches: PatchReport[];
  abstentions: Finding[];
  summary: {
    total_findings_before: number;
    actionable_before: number;
    actionable_after: number;
    verified_fixed_count: number;
    abstained_policy_count: number;
    unreachable_info_filtered: number;
    broken_builds: number;
    avg_mss_token_compression_pct: number;
    scan_latency_ms: number;
    total_latency_ms: number;
    llm_calls_made: number;
  };
}

export interface ProjectSummary {
  id: string;
  name: string;
  source_type: "github" | "zip" | "reference";
  source_label: string;
  security_score: number;
  mode: string;
  actionable_open: number;
  verified_fixed: number;
  abstained: number;
  scan_latency_ms: number;
  node_count: number;
}

export interface ProjectMetaDetail {
  id: string;
  name: string;
  source_type: "github" | "zip" | "reference";
  source_label: string;
  security_score: number;
  digest: string;
}

export interface BreachAttack {
  id: string;
  title: string;
  command: string;
  blocked: boolean;
  http_status: number;
  active_sql_policy?: string;
  dpdp_exposure?: string;
  leaked_rows?: Array<Record<string, string | number>>;
  legitimate_user_check?: string;
  extracted_secret?: string | null;
  bff_guards?: Record<string, boolean>;
  bff_probe?: string;
  sqli_payload_used?: string;
  sqli_rows_dumped?: number;
  sqli_leaked_data?: Array<Record<string, string | number>>;
  sqli_error?: string | null;
  razorpay_response?: Record<string, unknown>;
  razorpay_zero_rupee_status?: string;
  legitimate_checkout_check?: string;
  current_dependencies?: Record<string, string>;
  slopsquat_status?: string;
  cve_status?: string;
}

export interface BreachSimulation {
  latency_ms: number;
  all_blocked: boolean;
  blocked_count: number;
  total_attacks: number;
  attacks: BreachAttack[];
}

export interface ProjectDetailPayload {
  project: ProjectMetaDetail;
  report: ScanAndHealReport;
  files: Record<string, string>;
  before_files: Record<string, string>;
  breach: BreachSimulation | null;
}

export interface StreamEventItem {
  stage: string;
  message: string;
  elapsed_ms: number;
  rule_id?: string;
  file_path?: string;
}

export interface ComparisonRow {
  system: string;
  securityeval_recall_pct: number;
  vibestack_recall_pct: number;
  overall_verified_autofix_pct: number;
  false_positive_rate_pct: number;
  broken_builds_pct: number;
  median_latency_ms: number;
}

export interface AblationRow {
  file_lines: number;
  full_file_tokens: number;
  mss_slice_lines: number;
  mss_slice_tokens: number;
  token_reduction_pct: number;
}

export interface FailureCase {
  id: string;
  boundary_type: string;
  expected: string;
  abstained_safely: boolean;
  reason: string;
}

export interface EvalResults {
  benchmark_version: string;
  hypothesis: string;
  datasets: {
    securityeval_30_count: number;
    vibestack_vulnerable_count: number;
    vibestack_hard_negatives_count: number;
    failure_modes_count: number;
    total_evaluated_cases: number;
  };
  comparison_table: ComparisonRow[];
  context_scaling_ablation: AblationRow[];
  failure_modes_6: {
    total_boundary_cases: number;
    safe_abstentions: number;
    safe_abstention_rate_pct: number;
    unsafe_hallucinated_patches: number;
    cases: FailureCase[];
  };
}

export interface SupabaseAuditedTable {
  table: string;
  columns: string[];
  dpdp_pii_columns: string[];
  owner_column: string | null;
  anon_endpoint_open: boolean;
  anon_rows_visible: number;
  risk: "CRITICAL" | "HIGH" | "MEDIUM" | "SAFE";
}

export interface SupabaseAuditResult {
  supabase_url: string;
  latency_ms: number;
  tables_discovered: number;
  tables: SupabaseAuditedTable[];
  recommended_rls_migration: string;
}
