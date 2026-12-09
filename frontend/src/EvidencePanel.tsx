import { useRef, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { api } from "./api"
import type { Analysis, BehaviorSignals, EvidenceBrief, EvidenceCoverage, IPReputation, JobEvent, NetworkCandidate, Observation } from "./api"
import { BehaviorLinks } from "./BehaviorLinks"
import { stageLabel } from "./JobLifecycle"
import { BehaviorFlags } from "./BehaviorFlags"
import { AttackTechniques, CopyButton, ExpandableGraph } from "./AnalysisWidgets"
import { NetworkTriage } from "./NetworkTriage"

interface ArtifactNode {
  name: string
  children: Map<string, ArtifactNode>
  evidence: number[]
}

function organizeArtifacts(observations: Observation[]) {
  const root = new Map<string, ArtifactNode>()
  observations.forEach((item, index) => {
    const path = ["file", "directory", "registry", "image"].includes(item.category)
      ? item.target.split(/[\\/]+/).filter(Boolean)
      : [item.target]
    const segments = path.length > 24 ? [...path.slice(0, 23), path.slice(23).join("\\")] : path
    let children = root
    for (const name of [item.category, ...(segments.length ? segments : [item.target])]) {
      let node = children.get(name)
      if (!node) {
        node = { name, children: new Map(), evidence: [] }
        children.set(name, node)
      }
      node.evidence.push(index + 1)
      children = node.children
    }
  })
  return root
}

function ArtifactBranch({ node, select }: { node: ArtifactNode; select: (id: number) => void }) {
  const children = Array.from(node.children.values())
  const descendants = new Set(children.flatMap(child => child.evidence))
  const events = node.evidence.filter(id => !descendants.has(id))
  if (!children.length && events.length === 1) {
    return <button className="artifact-leaf" onClick={() => select(events[0])}>{node.name}</button>
  }
  return <details className="artifact-branch">
    <summary>{node.name} <span className="muted">({node.evidence.length})</span></summary>
    {children.map(child => <ArtifactBranch key={child.name} node={child} select={select} />)}
    {events.map(id => <button className="artifact-leaf" key={id} onClick={() => select(id)}>Observation #{id}</button>)}
  </details>
}

export function EvidencePanel({ sha256, jobId, observations, saved, enableAgent, events, coverage, signals, reputation, analysis, candidates }: {
  sha256: string
  jobId: number
  observations: Observation[]
  saved?: EvidenceBrief | null
  enableAgent: boolean
  events?: JobEvent[]
  coverage?: EvidenceCoverage
  signals?: BehaviorSignals
  reputation?: Record<string, IPReputation>
  analysis?: Analysis
  candidates?: NetworkCandidate[]
}) {
  const [eventId, setEventId] = useState<number>()
  const detail = useRef<HTMLDivElement>(null)
  const cache = useQueryClient()
  const observation = eventId !== undefined ? observations[eventId - 1] : undefined
  const agent = useMutation({
    mutationFn: () => api<EvidenceBrief>(`/samples/${sha256}/reports/${jobId}/agent`, { method: "POST" }),
    onSuccess: () => cache.invalidateQueries({ queryKey: ["report", sha256, jobId] }),
  })
  const brief = agent.data ?? saved
  const timeline = [
    ...(events ?? []).map((event, index) => ({ key: `job-${index}`, time: event.timestamp, title: stageLabel(event.stage), detail: event.detail, id: null })),
    ...observations.map((event, index) => ({ key: `obs-${index}`, time: event.timestamp, title: event.target, detail: event.detail, id: index + 1 })),
  ].sort((first, second) => (Date.parse(first.time) || Number.MAX_SAFE_INTEGER) - (Date.parse(second.time) || Number.MAX_SAFE_INTEGER))
  function select(id: number) {
    setEventId(id)
    requestAnimationFrame(() => detail.current?.scrollIntoView({ block: "nearest" }))
  }

  return <>
    <AttackTechniques data={analysis} signals={signals} onEvidence={select} />
    {candidates && <NetworkTriage candidates={candidates} onEvidence={select} />}
    {coverage && <section className="evidence-summary">
      <h2>Recording coverage</h2>
      <p>{coverage.event_count} recorded events · {coverage.linked_processes} linked processes</p>
      {coverage.recording_scope && <>
        <p className="muted">Export window {new Date(coverage.recording_scope.window_start).toLocaleString()} through {new Date(coverage.recording_scope.window_end).toLocaleString()}</p>
        <p className="muted">Log: {coverage.recording_scope.channel}. Requested event IDs: {coverage.recording_scope.requested_event_ids.join(", ")}.</p>
      </>}
      {coverage.first_event && coverage.last_event && <p className="muted">Observed window {new Date(coverage.first_event).toLocaleString()} through {new Date(coverage.last_event).toLocaleString()}</p>}
      {Object.keys(coverage.sources).length > 0 && <p className="muted">Sources: {Object.entries(coverage.sources).map(([name, count]) => `${name} (${count})`).join(", ")}</p>}
      {Object.keys(coverage.categories).length > 0 && <p className="muted">Captured categories: {Object.keys(coverage.categories).join(", ")}</p>}
      <p className="muted">Coverage reflects the imported recording. Missing events do not establish that activity did not occur.</p>
    </section>}
    {enableAgent && signals && <BehaviorFlags sha256={sha256} jobId={jobId} signals={signals} reputation={reputation ?? {}} onEvidence={select} />}
    {timeline.length > 0 && <section className="evidence-summary">
      <h2>Run timeline</h2><ol className="recorded-timeline report-timeline">{timeline.map(item => <li key={item.key}>
        <span className="muted">{Number.isNaN(Date.parse(item.time)) ? item.time : new Date(item.time).toLocaleString()}</span>
        {item.id === null ? <strong>Job · {item.title}</strong> : <button className="artifact-leaf" onClick={() => select(item.id!)}>Observed #{item.id} · {item.title}</button>}
        {item.detail && <p>{item.detail}</p>}
      </li>)}</ol>
    </section>}
    {enableAgent && <section className="evidence-summary">
      <div className="page-title"><h2>Evidence interpretation</h2>
        <button className="secondary" disabled={agent.isPending || !observations.length} onClick={() => agent.mutate()}>
          {agent.isPending ? "Analyzing…" : "Analyze recorded behavior"}
        </button>
      </div>
      {agent.error && <p className="error" role="alert">{agent.error.message}</p>}
      {brief && <>
        <p className="muted">{brief.source === "local_model" ? `Local model · ${brief.model}` : "Rule-based summary"} · {new Date(brief.generated_at).toLocaleString()}</p>
        <p>{brief.summary}</p>
        <ul className="evidence-findings">{brief.findings.map((finding, index) => <li key={index}>
          {finding.text}{" "}{finding.evidence.map(id => <button key={id} className="evidence-ref" onClick={() => select(id)}>#{id}</button>)}
        </li>)}</ul>
        {brief.limitations.length > 0 && <details><summary>Coverage limits</summary>
          <ul className="evidence-findings">{brief.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul>
        </details>}
      </>}
    </section>}
    {observations.length > 0 && <ExpandableGraph><BehaviorLinks observations={observations} onEvidence={select} /></ExpandableGraph>}
    {observations.length > 0 && <section className="artifact-section">
      <h2>Artifact tree</h2>
      <div className="artifact-layout">
        <div className="artifact-tree">{Array.from(organizeArtifacts(observations).values()).map(node =>
          <ArtifactBranch key={node.name} node={node} select={select} />)}</div>
        <div className="artifact-detail" ref={detail} aria-live="polite">
          {observation ? <>
            <h3>Observation #{eventId}</h3><p className="muted">{observation.category} · {observation.timestamp} · {observation.source ?? "recorded"}</p>
            {observation.process_id != null && <p className="muted">PID {observation.process_id}{observation.event_id != null && ` · Event ${observation.event_id}`}</p>}
            {observation.initiated != null && <p className="muted">Connection direction · {observation.initiated ? "Initiated by the process" : "Incoming"}</p>}
            <p><code>{observation.target}</code>{" "}<CopyButton key={eventId} value={observation.target} label="Copy target" /></p>
            {observation.detail && <p>{observation.detail}</p>}
          </> : <p className="muted">Select an artifact or evidence reference to see its recorded details.</p>}
        </div>
      </div>
    </section>}
  </>
}
