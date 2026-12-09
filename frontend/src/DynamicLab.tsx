import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Link, useSearchParams } from "react-router-dom"
import { api } from "./api"
import type { Analysis, Job } from "./api"

type ProcessRow = { pid: number; parent_pid: number | null; name: string; cpu_percent: number | null; memory_bytes: number | null }
type Snapshot = {
  timestamp: string
  cpu_percent: number
  memory_bytes: number
  processes: ProcessRow[]
  guest_cpu_percent?: number | null
  guest_memory_bytes?: number | null
  guest_process_count?: number | null
  guest_processes?: ProcessRow[] | null
}
type DemoRun = Job & { sha256: string }
type DemoReport = { job: Job; analysis: Analysis & { performance?: Snapshot[] } }

const mib = (bytes: number) => `${(bytes / 1024 ** 2).toFixed(1)} MB`

function processTree(processes: ProcessRow[]) {
  const byPid = new Map(processes.map(process => [process.pid, process]))
  const children = new Map<number, ProcessRow[]>()
  for (const row of processes) {
    if (row.parent_pid === null || row.parent_pid === row.pid) continue
    const siblings = children.get(row.parent_pid) ?? []
    siblings.push(row)
    children.set(row.parent_pid, siblings)
  }
  const seen = new Set<number>()
  const rows: (ProcessRow & { depth: number })[] = []
  function visit(row: ProcessRow, depth: number) {
    if (seen.has(row.pid)) return
    seen.add(row.pid)
    rows.push({ ...row, depth })
    for (const child of children.get(row.pid) ?? []) visit(child, depth + 1)
  }
  processes.filter(row => row.parent_pid === null || !byPid.has(row.parent_pid)).forEach(row => visit(row, 0))
  processes.forEach(row => visit(row, 0))
  return rows
}

function peakProcesses(frames: Snapshot[]) {
  const peaks = new Map<number, ProcessRow>()
  for (const frame of frames) {
    for (const row of frame.processes) {
      const previous = peaks.get(row.pid)
      peaks.set(row.pid, {
        ...row, cpu_percent: Math.max(row.cpu_percent ?? 0, previous?.cpu_percent ?? 0),
        memory_bytes: Math.max(row.memory_bytes ?? 0, previous?.memory_bytes ?? 0),
      })
    }
  }
  return Array.from(peaks.values())
}

function PerformanceBars({ values, memory }: { values: number[]; memory?: boolean }) {
  const ceiling = memory ? Math.max(1, ...values) : 100
  return <div className="dynamic-chart" aria-hidden="true">
    {values.map((value, index) => <div key={index} className="dynamic-bar"
      style={{ height: `${Math.max(2, value / ceiling * 100)}%` }} />)}
  </div>
}

export function DynamicLab() {
  const [params] = useSearchParams()
  const run = params.get("run")
  const [scope, setScope] = useState<"guest" | "demo">("guest")
  const [filter, setFilter] = useState("")
  const latest = useQuery({
    queryKey: ["performance-history", run],
    queryFn: () => api<DemoRun | null>(`/flare/performance-history/${encodeURIComponent(run ?? "")}`),
    enabled: !!run,
  })
  const job = latest.data
  const report = useQuery({
    queryKey: ["demo-report", job?.id],
    queryFn: () => api<DemoReport>(`/samples/${job?.sha256}/reports/${job?.id}`),
    enabled: job?.status === "complete",
  })
  const saved = report.data
  const frames = saved?.analysis.performance ?? []
  const last = frames.at(-1)
  const guest = scope === "guest"
  const processes = guest
    ? (last?.guest_processes ?? []).map(row => ({ ...row, depth: 0 }))
    : processTree(saved ? peakProcesses(frames) : last?.processes ?? [])
  const filtered = processes.filter(row => `${row.name} ${row.pid}`.toLowerCase().includes(filter.trim().toLowerCase()))
  const cpu = frames.map(frame => guest ? frame.guest_cpu_percent : frame.cpu_percent).filter((value): value is number => typeof value === "number")
  const memory = frames.map(frame => guest ? frame.guest_memory_bytes : frame.memory_bytes).filter((value): value is number => typeof value === "number")
  const observed = (saved?.analysis.observations ?? []).filter(item => item.category === "directory" || item.category === "file")

  function generateReport() {
    if (!saved || !job) return
    const url = URL.createObjectURL(new Blob([JSON.stringify(saved, null, 2)], { type: "application/json" }))
    const link = document.createElement("a")
    link.href = url
    link.download = `malscope-dynamic-report-${job.id}.json`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return <>
    <div className="page-title">
      <div><h1>Performance history</h1><p className="muted">View measurements from a saved FLARE session.</p></div>
    </div>
    {!run && <p>Select a saved report from <Link to="/jobs">Job history</Link>.</p>}
    {run && latest.data === null && <p>Run not found.</p>}
    {[latest.error, report.error].filter(Boolean).map((error, index) => <p key={index} role="alert" className="error">{error?.message}</p>)}
    {job && <>
      <div className="page-title"><p className="job-status" role="status">Run #{job.id} · {job.status}{job.error && ` · ${job.error}`}</p>
        <div className="live-toolbar">
          <Link to={`/samples/${job.sha256}?tab=reports`}>Open saved runs</Link>
          <button className="secondary" disabled={!saved} onClick={generateReport}>Generate report</button>
        </div>
      </div>
      <div className="tabs" aria-label="Process scope">
        <button aria-pressed={guest} onClick={() => setScope("guest")}>All FLARE processes</button>
        <button aria-pressed={!guest} onClick={() => setScope("demo")}>Demo process tree</button>
      </div>
      <div className="stats dynamic-stats">
        <div className="panel"><span>{saved ? "Peak CPU" : "CPU usage"}</span>
          <strong>{cpu.length ? `${saved ? Math.max(...cpu) : cpu.at(-1)}%` : "—"}</strong><PerformanceBars values={cpu} /></div>
        <div className="panel"><span>{saved ? "Peak memory" : guest ? "Guest memory in use" : "Working set"}</span>
          <strong>{memory.length ? mib(saved ? Math.max(...memory) : memory[memory.length - 1]) : "—"}</strong><PerformanceBars values={memory} memory /></div>
      </div>
      <section className="panel">
        <div className="page-title"><h2>{guest ? `FLARE processes${last?.guest_process_count != null ? ` (${last.guest_process_count})` : ""}` : "Demo process tree"}</h2>
          {processes.length > 0 && <input className="catalog-search" type="search" aria-label="Search processes" placeholder="Search name or PID" value={filter} onChange={event => setFilter(event.target.value)} />}
        </div>
        {guest && saved && last?.guest_processes && <p className="muted">Process list from the final snapshot.</p>}
        {guest && last?.guest_process_count != null && last.guest_process_count > processes.length && <p className="muted">Showing the first {processes.length.toLocaleString()} processes.</p>}
        {filtered.length ? <div className="table-wrap"><table><thead><tr><th>Process</th><th>PID</th><th>Parent PID</th><th>CPU</th><th>Memory</th></tr></thead>
          <tbody>{filtered.map(process => <tr key={process.pid}>
            <td style={{ paddingLeft: `${0.75 + process.depth}rem` }}>{process.name}</td><td>{process.pid}</td><td>{process.parent_pid ?? "—"}</td>
            <td>{process.cpu_percent == null ? "—" : `${process.cpu_percent}%`}</td><td>{process.memory_bytes == null ? "—" : mib(process.memory_bytes)}</td>
          </tr>)}</tbody></table></div> : <p className="muted">{processes.length ? "No processes match your search." : "This report has no measurements for this view."}</p>}
      </section>
      <section className="panel"><h2>Directory attempts and created files</h2>
        {observed.length ? <div className="table-wrap"><table><thead><tr><th>Type</th><th>Path</th><th>Activity</th></tr></thead>
          <tbody>{observed.map((item, index) => <tr key={index}><td>{item.category}</td><td><code>{item.target}</code></td><td>{item.detail}</td></tr>)}</tbody>
        </table></div> : <p className="muted">Artifact details appear when FLARE returns the completed report.</p>}
      </section>
    </>}
  </>
}
