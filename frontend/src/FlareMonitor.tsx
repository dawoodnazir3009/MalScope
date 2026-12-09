import { useEffect, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { api } from "./api"
import { WorkerStatus } from "./JobLifecycle"
import { WarningIcon } from "./Visualizations"
import { CopyButton, Loading } from "./AnalysisWidgets"

type Process = { pid: number; parent_pid: number | null; name: string; cpu_percent: number | null; memory_bytes: number | null }
type Snapshot = { cpu_percent: number; memory_bytes: number; total_memory_bytes: number; process_count: number; processes: Process[] }
type Guest = { online: boolean; received_at: string | null; snapshot: Snapshot | null }
type Reading = { cpu: number; memory: number | null; time: string }
const mib = (bytes: number) => `${(bytes / 1024 ** 2).toLocaleString(undefined, { maximumFractionDigits: 1 })} MiB`

function processRows(processes: Process[], tree: boolean) {
  const ordered = [...processes].sort((first, second) => first.pid - second.pid)
  if (!tree) return ordered.map(process => ({ ...process, depth: 0 }))
  const parents = new Set(ordered.map(process => process.pid))
  const children = new Map<number, Process[]>()
  const roots = []
  for (const process of ordered) {
    const parent = process.parent_pid
    if (parent == null || parent === process.pid || !parents.has(parent)) {
      roots.push(process)
    } else {
      const siblings = children.get(parent) ?? []
      siblings.push(process)
      children.set(parent, siblings)
    }
  }
  const seen = new Set<number>()
  const rows: (Process & { depth: number })[] = []
  for (const root of [...roots, ...ordered]) {
    const pending = [{ process: root, depth: 0 }]
    while (pending.length) {
      const { process, depth } = pending.pop()!
      if (seen.has(process.pid)) continue
      seen.add(process.pid)
      rows.push({ ...process, depth })
      const descendants = children.get(process.pid) ?? []
      for (let index = descendants.length - 1; index >= 0; index -= 1) {
        pending.push({ process: descendants[index], depth: depth + 1 })
      }
    }
  }
  return rows
}

function Usage({ title, value, readings, tone }: { title: string; value: string; readings: (number | null)[]; tone: string }) {
  const validCount = readings.filter(reading => reading !== null).length
  return <div className={`panel telemetry-card ${tone}`}>
    <span>{title}</span><strong>{value}</strong>
    {validCount ? <>
      <div className="telemetry-plot">
        <div className="telemetry-axis" aria-hidden="true"><span>100%</span><span>50%</span><span>0%</span></div>
        <div className="dynamic-chart" aria-hidden="true">{readings.map((reading, index) =>
          <div className="dynamic-bar" key={index} style={{ height: `${Math.max(0, Math.min(100, reading ?? 0))}%` }}
            title={reading === null ? "Unavailable" : `${reading.toFixed(1)}%`} />)}</div>
      </div>
      <p className="muted chart-caption">{validCount} received {validCount === 1 ? "reading" : "readings"} · oldest to newest</p>
    </> : <p className="muted chart-caption">Waiting for live readings</p>}
  </div>
}

export function FlareMonitor() {
  const query = useQuery({
    queryKey: ["flare-telemetry"], queryFn: () => api<Guest>("/flare/telemetry"), refetchInterval: 3500,
  })
  const [history, setHistory] = useState<Reading[]>([])
  const [tree, setTree] = useState(true)
  const [filter, setFilter] = useState("")
  const [collapsed, setCollapsed] = useState<Set<number>>(new Set())
  const [selectedPid, setSelectedPid] = useState<number>()
  const snapshot = query.data?.snapshot
  const received = query.data?.received_at
  const online = query.data?.online && !query.error
  useEffect(() => {
    if (!snapshot || !received || !online) return
    const memory = snapshot.total_memory_bytes > 0 ? 100 * snapshot.memory_bytes / snapshot.total_memory_bytes : null
    const frame = { cpu: snapshot.cpu_percent, memory, time: received }
    setHistory(previous => previous.at(-1)?.time === received ? previous : [...previous.slice(-23), frame])
  }, [snapshot, received, online])
  const rows = useMemo(() => processRows(snapshot?.processes ?? [], tree), [snapshot, tree])
  const match = filter.trim().toLowerCase()
  const branches = new Set(rows.filter((row, index) => rows[index + 1]?.depth > row.depth).map(row => row.pid))
  let hiddenDepth = Infinity
  const visible = rows.filter(process => {
    if (match) return `${process.name} ${process.pid}`.toLowerCase().includes(match)
    if (process.depth > hiddenDepth) return false
    hiddenDepth = tree && collapsed.has(process.pid) ? process.depth : Infinity
    return true
  })
  const selected = rows.find(process => process.pid === selectedPid)

  return <>
    <div className="page-title">
      <div><h1>Dynamic analysis</h1><p className="muted">Live FLARE resources and processes. Recorded behavior is available in sample reports.</p></div>
      {query.data && <span className={`job-pill ${online ? "job-complete" : "job-failed"}`} role="status">
        {!online && <><WarningIcon /> </>}{online ? "Live" : received ? "Stale snapshot" : "Awaiting worker"}
      </span>}
    </div>
    <WorkerStatus />
    {query.isPending && <Loading>Loading guest telemetry…</Loading>}
    {query.error && <p className="error" role="alert">{query.error.message}</p>}
    {query.data && !snapshot && <section className="panel"><p>Start the updated FLARE worker to send live measurements.</p></section>}
    {snapshot && <>
      <p className="muted">Last received {received ? new Date(received).toLocaleTimeString() : "—"}</p>
      <div className="stats dynamic-stats">
        <Usage title="Guest CPU" value={`${snapshot.cpu_percent}%`} readings={history.map(item => item.cpu)} tone="telemetry-cpu" />
        <Usage title="Guest memory in use" value={`${mib(snapshot.memory_bytes)} / ${mib(snapshot.total_memory_bytes)}`} readings={history.map(item => item.memory)} tone="telemetry-memory" />
      </div>
      <section className="panel">
        <div className="page-title">
          <h2>Windows processes ({snapshot.process_count.toLocaleString()})</h2>
          <input type="search" className="catalog-search" aria-label="Search processes" placeholder="Search name or PID" value={filter} onChange={event => setFilter(event.target.value)} />
        </div>
        <div className="tabs" aria-label="Process view">
          <button aria-pressed={tree} onClick={() => setTree(true)}>Process tree</button>
          <button aria-pressed={!tree} onClick={() => setTree(false)}>Process list</button>
          {tree && !match && <>
            <button className="secondary" onClick={() => setCollapsed(new Set())}>Expand all</button>
            <button className="secondary" onClick={() => setCollapsed(new Set(branches))}>Collapse all</button>
          </>}
        </div>
        {selected && <div className="chart-inset process-detail">
          <strong>{selected.name}</strong><span>PID {selected.pid} · Parent PID {selected.parent_pid ?? "—"}</span>
          <CopyButton value={String(selected.pid)} label="Copy PID" />
        </div>}
        {snapshot.process_count > rows.length && <p className="muted">Showing the first {rows.length.toLocaleString()} processes.</p>}
        <div className="table-wrap monitor-processes"><table><thead><tr><th>Process</th><th>PID</th><th>Parent PID</th><th>CPU</th><th>Working set</th></tr></thead>
          <tbody>{visible.map(process => <tr key={process.pid}>
            <td style={{ paddingLeft: `${0.75 + (match ? 0 : Math.min(10, process.depth) * 0.9)}rem` }}>
              {tree && !match && branches.has(process.pid) && <button className="secondary compact process-toggle" type="button"
                aria-label={`${collapsed.has(process.pid) ? "Expand" : "Collapse"} ${process.name} PID ${process.pid}`}
                aria-expanded={!collapsed.has(process.pid)} onClick={() => setCollapsed(previous => {
                  const next = new Set(previous)
                  if (next.has(process.pid)) next.delete(process.pid)
                  else next.add(process.pid)
                  return next
                })}>{collapsed.has(process.pid) ? "▸" : "▾"}</button>}
              <button className="secondary compact process-name" aria-pressed={selectedPid === process.pid}
                onClick={() => setSelectedPid(process.pid)}>{process.name}</button>
            </td>
            <td>{process.pid}</td><td>{process.parent_pid ?? "—"}</td>
            <td>{process.cpu_percent == null ? "—" : `${process.cpu_percent}%`}</td>
            <td>{process.memory_bytes == null ? "—" : mib(process.memory_bytes)}</td>
          </tr>)}</tbody>
        </table></div>
        {!visible.length && <p className="muted">{match ? "No matching processes." : "No process details received."}</p>}
      </section>
    </>}
  </>
}
