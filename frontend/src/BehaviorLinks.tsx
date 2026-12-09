import { useMemo, useState } from "react"
import type { Observation } from "./api"

type EventRef = { event: Observation; id: number }
type Process = { key: string; name: string; pid?: number; parent?: string; events: EventRef[] }

function relatedProcesses(observations: Observation[]) {
  const processes = new Map<string, Process>()
  observations.forEach((event, index) => {
    const key = event.process_guid || ""
    let process = processes.get(key)
    if (!process) {
      process = { key, name: key ? "Recorded process" : "Unattributed events", events: [] }
      processes.set(key, process)
    }
    if (event.process_id != null) process.pid = event.process_id
    if (event.event_id === 1 && event.category === "process") {
      process.name = event.target.split(/[\\/]/).at(-1) || event.target
      process.parent = event.parent_process_guid ?? undefined
    }
    process.events.push({ event, id: index + 1 })
  })
  return processes
}

const label = (process: Process) => `${process.name}${process.pid == null ? "" : ` · PID ${process.pid}`}`

export function BehaviorLinks({ observations, onEvidence }: { observations: Observation[]; onEvidence: (id: number) => void }) {
  const processes = useMemo(() => relatedProcesses(observations), [observations])
  const [selected, setSelected] = useState<string>()
  const [category, setCategory] = useState<string>()
  const [target, setTarget] = useState<string>()
  const process = processes.get(selected ?? "\0") ?? processes.values().next().value as Process | undefined
  if (!process) return null
  const parent = process.parent ? processes.get(process.parent) : undefined
  const children = Array.from(processes.values()).filter(candidate => candidate.parent === process.key && candidate.key !== process.key)
  const groups = new Map<string, EventRef[]>()
  for (const ref of process.events) {
    const list = groups.get(ref.event.category) ?? []
    list.push(ref)
    groups.set(ref.event.category, list)
  }
  const related = groups.get(category ?? "") ?? process.events
  const targets = new Map<string, EventRef[]>()
  for (const ref of related) {
    const key = JSON.stringify([ref.event.category, ref.event.target])
    const refs = targets.get(key) ?? []
    refs.push(ref)
    targets.set(key, refs)
  }
  const visible = target ? targets.get(target) ?? related : related

  function choose(key: string) {
    setSelected(key)
    setCategory(undefined)
    setTarget(undefined)
  }

  return <section className="artifact-section">
    <div className="page-title">
      <h2>Attack relationships</h2>
      <label className="behavior-selector">Recorded process<select value={process.key} onChange={event => choose(event.target.value)}>
        {Array.from(processes.values()).map(candidate => <option key={candidate.key} value={candidate.key}>{label(candidate)}</option>)}
      </select></label>
    </div>
    <p className="muted">Explore the recorded relationships between processes and targets. Select an evidence reference to inspect the source event.</p>
    {!process.key && <p className="muted">These events have no process GUID. The view groups them by observation type.</p>}
    <div className="behavior-flow" aria-label="Recorded attack relationship graph">
      <div className="behavior-column"><span>Recorded parent</span>
        {parent ? <button className="secondary" onClick={() => choose(parent.key)}>{label(parent)}</button> : <span className="muted">Unavailable</span>}
      </div>
      <span className="behavior-arrow" aria-hidden="true">→</span>
      <div className="behavior-column"><span>{process.key ? "Selected process" : "Attribution"}</span>
        <strong className="behavior-center">{label(process)}</strong>
      </div>
      <span className="behavior-arrow" aria-hidden="true">→</span>
      <div className="behavior-column"><span>Child processes and observations</span>
        {children.map(child => <button className="secondary" key={child.key} onClick={() => choose(child.key)}>{label(child)}</button>)}
        {Array.from(groups.entries()).map(([name, events]) => <button className="secondary" key={name}
          aria-pressed={category === name} onClick={() => { setTarget(undefined); setCategory(category === name ? undefined : name) }}>{name} ({events.length})</button>)}
      </div>
    </div>
    <label className="behavior-selector">Recorded target
      <select value={target ?? ""} onChange={event => setTarget(event.target.value || undefined)}>
        <option value="">All targets ({targets.size})</option>
        {[...targets].map(([key, refs]) => <option key={key} value={key}>
          {refs[0].event.category} · {refs[0].event.target} ({refs.length})
        </option>)}
      </select>
    </label>
    <div className="behavior-events" aria-label="Events for selected behavior">
      {visible.map(({ event, id }) => <button className="artifact-leaf" key={id} onClick={() => onEvidence(id)}>
        <span className="muted">#{id} · {event.category}</span>{" "}{event.target}
      </button>)}
    </div>
  </section>
}
