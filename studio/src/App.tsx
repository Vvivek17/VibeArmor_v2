import React, { useCallback, useEffect, useState } from "react";
import {
  Shield,
  LayoutGrid,
  Network,
  FileDiff,
  Crosshair,
  Code2,
  FlaskConical,
  Cpu,
  CheckCircle2,
  PlusCircle,
  ChevronRight,
} from "lucide-react";
import {
  BreachSimulation,
  EvalResults,
  ProjectDetailPayload,
  ProjectSummary,
  StreamEventItem,
} from "./types";
import { ImportHubView } from "./components/ImportHubView";
import { TopologyCanvas } from "./components/TopologyCanvas";
import { SplitDiffIdeView } from "./components/SplitDiffIdeView";
import { LiveExploitLabView } from "./components/LiveExploitLabView";
import { SandboxAndSupabaseView } from "./components/SandboxAndSupabaseView";
import { ResearchBenchmarkView } from "./components/ResearchBenchmarkView";

type StudioView = "hub" | "topology" | "ide" | "exploit" | "sandbox" | "research";

export default function App() {
  const [view, setView] = useState<StudioView>("hub");
  const [slmLabel, setSlmLabel] = useState<string>("Qwen2.5-Coder GGUF · Local");

  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<string>("vibebazaar-india");
  const [projectDetail, setProjectDetail] = useState<ProjectDetailPayload | null>(null);
  const [selectedFile, setSelectedFile] = useState<string>("supabase/migrations/001_vibebazaar_schema.sql");

  const [healing, setHealing] = useState<boolean>(false);
  const [streamEvents, setStreamEvents] = useState<StreamEventItem[]>([]);
  const [evalData, setEvalData] = useState<EvalResults | null>(null);

  const refreshProjectsList = useCallback(async () => {
    try {
      const res = await fetch("/api/projects");
      if (res.ok) {
        const data = await res.json();
        setProjects(data.projects || []);
      }
    } catch {
      // ignore transient network error
    }
  }, []);

  const loadProjectDetail = useCallback(async (pid: string) => {
    const res = await fetch(`/api/projects/${pid}`);
    if (!res.ok) return;
    const detail: ProjectDetailPayload = await res.json();
    setActiveProjectId(pid);
    setProjectDetail(detail);
    const allPaths = Object.keys(detail.files || {});
    if (allPaths.length > 0 && !detail.files[selectedFile]) {
      setSelectedFile(allPaths[0]);
    }
  }, [selectedFile]);

  useEffect(() => {
    fetch("/api/health")
      .then((r) => r.json())
      .then((d) => {
        if (d?.slm?.gguf_model_cached) {
          setSlmLabel("Qwen2.5-Coder GGUF · On-Device");
        } else if (d?.slm?.ollama_online) {
          setSlmLabel("Ollama Qwen2.5-Coder · Local");
        }
      })
      .catch(() => {});

    refreshProjectsList();
    loadProjectDetail("vibebazaar-india");
    fetch("/api/eval/results")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => d && setEvalData(d))
      .catch(() => {});
  }, [loadProjectDetail, refreshProjectsList]);

  async function triggerStreamingHeal() {
    if (!activeProjectId || healing) return;
    setHealing(true);
    setStreamEvents([]);
    try {
      const res = await fetch(`/api/projects/${activeProjectId}/heal-stream`, {
        method: "POST",
      });
      if (!res.ok || !res.body) {
        // Fallback to standard heal endpoint
        const syncRes = await fetch(`/api/projects/${activeProjectId}/heal`, { method: "POST" });
        if (syncRes.ok) {
          const payload: ProjectDetailPayload = await syncRes.json();
          setProjectDetail(payload);
          refreshProjectsList();
        }
        return;
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";
        for (const ln of lines) {
          if (!ln.trim()) continue;
          try {
            const msg = JSON.parse(ln);
            if (msg.type === "progress" && msg.event) {
              setStreamEvents((prev) => [...prev, msg.event]);
            } else if (msg.type === "complete" && msg.payload) {
              const payload: ProjectDetailPayload = msg.payload;
              setProjectDetail(payload);
              if (payload.files["src/app/api/vibearmor/openai/route.ts"]) {
                setSelectedFile("src/app/api/vibearmor/openai/route.ts");
              }
              refreshProjectsList();
            }
          } catch {
            // ignore partial line
          }
        }
      }
    } finally {
      setHealing(false);
    }
  }

  async function triggerProjectReset() {
    if (!activeProjectId || healing) return;
    const res = await fetch(`/api/projects/${activeProjectId}/reset`, { method: "POST" });
    if (res.ok) {
      const payload: ProjectDetailPayload = await res.json();
      setProjectDetail(payload);
      setStreamEvents([]);
      const keys = Object.keys(payload.files || {});
      if (keys.length > 0) setSelectedFile(keys[0]);
      refreshProjectsList();
    }
  }

  const navItems: Array<{ id: StudioView; label: string; sub: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: "hub", label: "Repositories & Import", sub: "GitHub URL · ZIP Upload", icon: LayoutGrid },
    { id: "topology", label: "Security Topology", sub: "Cross-Layer SVG Graph", icon: Network },
    { id: "ide", label: "Split-Diff Code IDE", sub: "MSS · 3-Gate · Git Patch", icon: FileDiff },
    { id: "exploit", label: "Live Exploit Lab", sub: "Real SQLite & HMAC Replay", icon: Crosshair },
    { id: "sandbox", label: "Sandbox & Supabase", sub: "Paste Code · Live BaaS", icon: Code2 },
    { id: "research", label: "Empirical Benchmarks", sub: "SecurityEval · Ablations", icon: FlaskConical },
  ];

  const openActionable = projectDetail
    ? projectDetail.report.mode === "auto_heal"
      ? projectDetail.report.summary.actionable_after
      : projectDetail.report.summary.actionable_before
    : 0;

  return (
    <div className="min-h-screen bg-[#F7F9FC] text-[#0F172A] flex flex-col lg:flex-row">
      {/* Left Precision SaaS Sidebar Rail */}
      <aside className="w-full lg:w-64 lg:shrink-0 border-b lg:border-b-0 lg:border-r border-slate-200 bg-white flex flex-col justify-between lg:sticky lg:top-0 lg:h-screen">
        <div>
          {/* Brand Header */}
          <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-600 text-white shadow-sm shadow-indigo-600/20">
                <Shield className="h-5 w-5 stroke-[2.2]" />
              </div>
              <div>
                <div className="flex items-center gap-1.5">
                  <span className="text-base font-extrabold tracking-tight text-slate-900">VibeArmor</span>
                  <span className="rounded bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-bold text-indigo-700">
                    v2.0
                  </span>
                </div>
                <div className="text-[11px] font-medium text-slate-500">Neuro-Symbolic DevSecOps</div>
              </div>
            </div>
          </div>

          {/* Active Workspace Selector */}
          <div className="px-4 py-3.5 border-b border-slate-100 bg-slate-50/60">
            <div className="flex items-center justify-between text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-1.5">
              <span>Active Workspace</span>
              <button
                type="button"
                onClick={() => setView("hub")}
                className="inline-flex items-center gap-0.5 text-indigo-600 hover:underline"
              >
                <PlusCircle className="h-3 w-3" /> Import
              </button>
            </div>
            <select
              value={activeProjectId}
              onChange={(e) => {
                setStreamEvents([]);
                loadProjectDetail(e.target.value);
              }}
              className="w-full rounded-xl border border-slate-200 bg-white px-2.5 py-2 text-xs font-bold text-slate-800 shadow-sm focus:border-indigo-500 focus:outline-none"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.security_score}/100)
                </option>
              ))}
            </select>
          </div>

          {/* Navigation Links */}
          <nav className="p-3 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-1 gap-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setView(item.id)}
                  className={`group flex items-center justify-between rounded-xl px-3 py-2.5 text-left transition ${
                    active
                      ? "bg-indigo-50/90 text-indigo-950 ring-1 ring-indigo-200"
                      : "text-slate-600 hover:bg-slate-50 hover:text-slate-900"
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`h-4 w-4 shrink-0 ${active ? "text-indigo-600" : "text-slate-400 group-hover:text-slate-600"}`} />
                    <div className="min-w-0">
                      <div className={`text-xs truncate ${active ? "font-bold" : "font-semibold"}`}>{item.label}</div>
                      <div className="hidden lg:block text-[10.5px] text-slate-400 truncate">{item.sub}</div>
                    </div>
                  </div>
                  {active && <ChevronRight className="hidden lg:block h-3.5 w-3.5 text-indigo-500 shrink-0" />}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Telemetry Footer */}
        <div className="hidden lg:block p-4 border-t border-slate-100 space-y-2.5 bg-slate-50/50">
          <div className="rounded-xl border border-slate-200 bg-white p-3 space-y-1.5">
            <div className="flex items-center gap-1.5 text-[11px] font-bold text-slate-800">
              <Cpu className="h-3.5 w-3.5 text-indigo-600" />
              {slmLabel}
            </div>
            <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-700">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
              3-Gate Safety Verifier Armed
            </div>
          </div>
          <div className="px-1 text-[10.5px] text-slate-400 leading-snug">
            <strong className="text-slate-600">Team NeXGen Coder&apos;s</strong>
            <br />
            Presidency University · Track 03
          </div>
        </div>
      </aside>

      {/* Main Content Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Context Strip */}
        <header className="sticky top-0 z-20 border-b border-slate-200/90 bg-white/90 backdrop-blur-md px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <span className="font-semibold text-slate-800">
              {navItems.find((n) => n.id === view)?.label}
            </span>
            <span>/</span>
            <span className="font-mono text-slate-600 truncate max-w-xs">
              {projectDetail?.project.name ?? "Loading..."}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            {projectDetail && (
              <span
                className={`rounded-full px-2.5 py-1 font-semibold ${
                  openActionable > 0
                    ? "bg-rose-50 text-rose-700 border border-rose-200"
                    : "bg-emerald-50 text-emerald-700 border border-emerald-200"
                }`}
              >
                {openActionable > 0
                  ? `${openActionable} Open Actionable Flaws`
                  : `0 Open Flaws (${projectDetail.report.summary.verified_fixed_count} Verified Fixes)`}
              </span>
            )}
            <span className="hidden sm:inline-flex rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-[11px] text-slate-600">
              DPDP Act 2023 · CVE-2025-48757
            </span>
          </div>
        </header>

        {/* Active View Body */}
        <main className="flex-1 p-5 sm:p-7 max-w-[1440px] w-full mx-auto">
          {view === "hub" && (
            <ImportHubView
              projects={projects}
              activeProjectId={activeProjectId}
              onSelectProject={(pid, target) => {
                setStreamEvents([]);
                loadProjectDetail(pid);
                if (target) setView(target);
              }}
              onImported={(detail) => {
                setProjectDetail(detail);
                setActiveProjectId(detail.project.id);
                const firstKey = Object.keys(detail.files || {})[0];
                if (firstKey) setSelectedFile(firstKey);
                refreshProjectsList();
                setView("topology");
              }}
            />
          )}

          {view === "topology" && projectDetail && (
            <TopologyCanvas
              projectName={projectDetail.project.name}
              securityScore={projectDetail.project.security_score}
              report={projectDetail.report}
              onJumpToFile={(fp) => {
                setSelectedFile(fp);
                setView("ide");
              }}
              onTriggerHeal={triggerStreamingHeal}
              healing={healing}
            />
          )}

          {view === "ide" && projectDetail && (
            <SplitDiffIdeView
              detail={projectDetail}
              selectedFile={selectedFile}
              onSelectFile={setSelectedFile}
              onTriggerHeal={triggerStreamingHeal}
              onTriggerReset={triggerProjectReset}
              healing={healing}
              streamEvents={streamEvents}
            />
          )}

          {view === "exploit" && (
            <LiveExploitLabView
              breach={projectDetail?.breach ?? null}
              onUpdateBreach={(b: BreachSimulation) =>
                setProjectDetail((prev) => (prev ? { ...prev, breach: b } : prev))
              }
              onTriggerHeal={async () => {
                if (activeProjectId !== "vibebazaar-india") {
                  await loadProjectDetail("vibebazaar-india");
                }
                await triggerStreamingHeal();
              }}
              onTriggerReset={async () => {
                if (activeProjectId !== "vibebazaar-india") {
                  await loadProjectDetail("vibebazaar-india");
                }
                await triggerProjectReset();
              }}
              healing={healing}
            />
          )}

          {view === "sandbox" && <SandboxAndSupabaseView />}

          {view === "research" && <ResearchBenchmarkView data={evalData} />}
        </main>
      </div>
    </div>
  );
}
