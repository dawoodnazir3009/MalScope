import type { NetworkCandidate } from "./api"

export function NetworkTriage({ candidates, onEvidence }: {
  candidates: NetworkCandidate[]
  onEvidence: (id: number) => void
}) {
  const references = (ids: number[]) => ids.map(id =>
    <button key={id} type="button" className="evidence-ref" onClick={() => onEvidence(id)}>#{id}</button>)
  return <section className="chart-inset">
    <h2>Network triage and C2 candidates</h2>
    <p className="muted">Review leads ranked by repetition, periodic connections, and saved reputation flags. Older recordings may lack direction. A high rank calls for review.</p>
    {!candidates.length && <p>No public IP connections or DNS names were identified in the recorded evidence.</p>}
    <div className="table-wrap"><table>
      <thead><tr><th>Observable</th><th>Score</th><th>Signals and evidence</th></tr></thead>
      <tbody>{candidates.map(item => <tr key={`${item.kind}-${item.value}`}>
        <td><code>{item.value}</code><div className="muted">{item.kind === "domain-name" ? "DNS name" : "Public IP"}</div></td>
        <td><span className={`job-pill ${item.reputation_flagged ? "job-failed" : item.periodicity ? "job-queued" : ""}`}>{item.score}/100</span></td>
        <td>
          {item.reputation_flagged && <p>Saved reputation flag</p>}
          {item.periodicity && <details>
            <summary>Periodic connections · {item.periodicity.interval_seconds}s median · {item.periodicity.jitter_percent}% variation</summary>
            <p>Endpoint <code>{item.periodicity.endpoint}</code> · Process GUID <code>{item.periodicity.process_guid}</code></p>
            <p>{references(item.periodicity.evidence)}</p>
          </details>}
          <details><summary>{item.evidence.length} recorded {item.evidence.length === 1 ? "event" : "events"}</summary>
            <p>{references(item.evidence)}</p>
          </details>
        </td>
      </tr>)}</tbody>
    </table></div>
  </section>
}
