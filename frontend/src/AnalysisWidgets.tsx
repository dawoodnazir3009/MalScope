import { useState } from "react"
import type { ReactNode } from "react"
import type { Analysis, BehaviorSignals, Job } from "./api"
import { stageLabel } from "./JobLifecycle"

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [status, setStatus] = useState("")
  return <span className="copy-control">
    <button className="secondary compact" type="button" onClick={async () => {
      try {
        if (navigator.clipboard) {
          await navigator.clipboard.writeText(value)
        } else {
          const field = document.createElement("textarea")
          const focused = document.activeElement
          field.value = value
          field.readOnly = true
          field.style.cssText = "position:fixed;top:0;left:0;opacity:0"
          document.body.appendChild(field)
          try {
            field.select()
            if (!document.execCommand("copy")) throw new Error("Clipboard unavailable")
          } finally {
            field.remove()
            if (focused instanceof HTMLElement) focused.focus({ preventScroll: true })
          }
        }
        setStatus("Copied")
      } catch { setStatus("Clipboard unavailable") }
    }}>{label}</button>
    <span role="status">{status}</span>
  </span>
}

export function Loading({ children }: { children: ReactNode }) {
  return <p className="analysis-loading" role="status"><span className="loading-ring" aria-hidden="true" />{children}</p>
}

export function FileIcon({ kind }: { kind: string }) {
  const mark = ({ pe: "EXE", script: ">_", archive: "ZIP" } as Record<string, string>)[kind] ?? "FILE"
  return <span className={`file-icon file-icon-${kind}`} aria-hidden="true">{mark}</span>
}

export function ExpandableGraph({ children }: { children: ReactNode }) {
  const [expanded, setExpanded] = useState(false)
  return <div className={`expandable-graph ${expanded ? "graph-expanded" : ""}`}>
    <button type="button" className="secondary compact graph-expand" aria-expanded={expanded} onClick={() => setExpanded(value => !value)}>
      {expanded ? "Shrink graph" : "Expand graph"}
    </button>
    {children}
  </div>
}

export function ScanTerminal({ jobs }: { jobs: Job[] }) {
  const scanning = jobs.some(job => job.status === "running")
  return <section className={`scan-terminal ${scanning ? "is-scanning" : ""}`}>
    <div className="terminal-header"><h2>Analysis terminal</h2><span className={`job-pill ${scanning ? "job-running" : ""}`}>{scanning ? "Scanning" : "Idle"}</span></div>
    <ul>{!jobs.length && <li><span aria-hidden="true">&gt; </span>No recent analysis jobs</li>}{jobs.map(job => <li key={job.id}>
      <span aria-hidden="true">&gt; </span>{job.kind === "flare" ? "FLARE" : job.kind === "flare_demo" ? "FLARE demo" : "Local static"} #{job.id}{" "}
      <span className={`job-pill job-${job.status}`}>{stageLabel(job.stage ?? job.status)}</span>
    </li>)}</ul>
  </section>
}

const publishedFamilies: Record<string, string> = {
  MalScope_Known_Truebot: "Truebot", MalScope_Known_IcedID: "IcedID",
  MalScope_Known_Bumblebee: "Bumblebee", MalScope_Known_RaspberryRobin_Spreader: "Raspberry Robin",
  MalScope_Known_Fauppod_Delivery: "Fauppod", MalScope_Known_WhisperGate_Stage1: "WhisperGate",
  MalScope_Known_WhisperGate_Stage2: "WhisperGate",
}

export function ThreatSummary({ data, signals }: { data?: Analysis; signals?: BehaviorSignals }) {
  const rules = data?.yara ?? []
  const exact = rules.filter(rule => rule.tags.includes("exact_hash") &&
    (rule.tags.includes("malware") || rule.tags.includes("malware_delivery")))
  const families = [...new Set(exact.map(rule => rule.family || publishedFamilies[rule.rule]).filter(Boolean))]
  const heuristic = new Set(rules.filter(rule => rule.tags.includes("potential_malware")).map(rule => rule.rule)).size
  const startup = Boolean(signals?.startup.length)
  const suspiciousIP = Object.values(data?.ip_reputation ?? {}).some(item => item.potential_malware)
  const score = exact.length ? 100 : Math.min(45, heuristic * 15) + (startup ? 25 : 0) + (suspiciousIP ? 20 : 0)
  return <section className="threat-summary chart-inset">
    <div key={score} className={`score-gauge ${score >= 70 ? "score-high" : score > 0 ? "score-review" : ""}`} style={{ "--score": `${score}%` } as React.CSSProperties}
      role={data ? "meter" : undefined} aria-label={data ? "Threat triage score" : undefined} aria-valuemin={data ? 0 : undefined} aria-valuemax={data ? 100 : undefined} aria-valuenow={data ? score : undefined}>
      <strong>{data ? <>{score}<small>/100</small></> : "—"}</strong>
    </div>
    <div>
      <h2>Threat score {score > 0 && <span className={`threat-pulse ${score >= 70 ? "threat-high" : ""}`} aria-hidden="true" />}</h2>
      <p>{!data ? "Waiting for a saved analysis" : exact.length ? "Published hash match" : score ? "Indicators require review" : "No scored indicators in this result"}</p>
      {data && <details><summary>How scoring works</summary><p className="muted">Rule-based review score. Exact hash match 100, static heuristics up to 45, recorded startup change 25, flagged IP reputation 20.</p></details>}
      <h3>Malware family prediction</h3>
      <p>{families.length ? `${families.join(", ")} · published SHA-256 association` : "Unknown · no local family match"}</p>
    </div>
  </section>
}

export function AttackTechniques({ data, signals, onEvidence }: { data?: Analysis; signals?: BehaviorSignals; onEvidence?: (id: number) => void }) {
  const startupRules = data?.yara?.filter(rule => rule.rule.startsWith("MalScope_Potential_") && rule.tags.includes("persistence")) ?? []
  const timing = data?.yara?.find(rule => rule.rule === "MalScope_Potential_PE_Delay_And_Time_Checks")
  const startup = signals?.startup ?? []
  return <section className="chart-inset">
    <h2>MITRE ATT&amp;CK techniques</h2>
    <p className="muted">Supported technique mappings. Select a highlighted cell to see the evidence.</p>
    <div className="technique-grid">
      <div><h3>Persistence / Privilege Escalation</h3>
      <details className={`technique-card ${startup.length ? "technique-observed" : startupRules.length ? "technique-lead" : ""}`}>
        <summary><strong>T1547.001</strong> Registry Run Keys / Startup Folder <span className={`job-pill ${startup.length ? "job-complete" : startupRules.length ? "job-queued" : ""}`}>{startup.length ? "Recorded" : startupRules.length ? "Static lead" : "No evidence"}</span></summary>
        <a href="https://attack.mitre.org/techniques/T1547/001/" target="_blank" rel="noreferrer">Open MITRE reference ↗</a>
        {startup.length > 0 && <p><span className="job-pill job-complete">Recorded change</span>{" "}
          {startup.map(item => onEvidence ? <button key={item.evidence} className="evidence-ref" onClick={() => onEvidence(item.evidence)}>#{item.evidence}</button> : <span key={item.evidence}> #{item.evidence}</span>)}</p>}
        {startupRules.length > 0 && <p><span className="job-pill job-queued">Static lead</span> {startupRules.map(rule => rule.rule).join(", ")}</p>}
      </details></div>
      <div><h3>Stealth / Discovery</h3>
      <details className={`technique-card ${timing ? "technique-lead" : ""}`}>
        <summary><strong>T1497.003</strong> Time Based Checks <span className={`job-pill ${timing ? "job-queued" : ""}`}>{timing ? "Static lead" : "No evidence"}</span></summary>
        <a href="https://attack.mitre.org/techniques/T1497/003/" target="_blank" rel="noreferrer">Open MITRE reference ↗</a>
        {timing && <p><span className="job-pill job-queued">Static lead</span> {timing.rule}</p>}
      </details></div>
    </div>
  </section>
}
