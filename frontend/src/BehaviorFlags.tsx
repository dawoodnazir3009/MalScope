import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { api } from "./api"
import type { BehaviorSignals, IPReputation } from "./api"

export function BehaviorFlags({ sha256, jobId, signals, reputation, onEvidence }: {
  sha256: string
  jobId: number
  signals: BehaviorSignals
  reputation: Record<string, IPReputation>
  onEvidence: (id: number) => void
}) {
  const cache = useQueryClient()
  const [address, setAddress] = useState(signals.destinations[0]?.ip ?? "")
  const [consent, setConsent] = useState(false)
  const lookup = useMutation({
    mutationFn: (ip: string) => api<IPReputation>(`/samples/${sha256}/reports/${jobId}/ip-reputation`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, confirm_public_submission: true }),
    }),
    onSuccess: () => cache.invalidateQueries({ queryKey: ["report", sha256, jobId] }),
  })
  const results = lookup.data ? { ...reputation, [lookup.data.ip]: lookup.data } : reputation
  if (!signals.startup.length && !signals.destinations.length) return null
  return <section className="evidence-summary">
    <h2>Behavior flags</h2>
    {signals.startup.length > 0 && <details open>
      <summary>Potential malware · recorded startup changes ({signals.startup.length})</summary>
      <ul className="evidence-findings">{signals.startup.map(item => <li key={item.evidence}>
        <button className="evidence-ref" onClick={() => onEvidence(item.evidence)}>#{item.evidence}</button>
        {" "}{item.kind} · <code>{item.target}</code>
      </li>)}</ul>
    </details>}
    {signals.destinations.length > 0 && <>
      <h3>Recorded public destinations</h3>
      <p className="muted">VirusTotal adds queried IPs to its dataset for community access. Only check an IP you are allowed to share.</p>
      <div className="inline">
        <label>Destination<select value={address} onChange={event => { setAddress(event.target.value); setConsent(false) }}>
          {signals.destinations.map(item => <option key={item.ip} value={item.ip}>{item.ip}</option>)}
        </select></label>
        <button className="secondary" disabled={!consent || !address || lookup.isPending} onClick={() => lookup.mutate(address)}>
          {lookup.isPending ? "Checking…" : "Check IP with VirusTotal"}
        </button>
      </div>
      <label className="inline"><input style={{ width: "auto" }} type="checkbox" checked={consent} onChange={event => setConsent(event.target.checked)} /> I can share this public IP.</label>
      {lookup.error && <p className="error" role="alert">{lookup.error.message}</p>}
      {Object.values(results).map(item => <p key={item.ip}>
        <code>{item.ip}</code>{" · "}<strong>{item.potential_malware ? "Potential malware signal" : "No malicious or suspicious scanner flags in this report"}</strong>
        {` · ${item.stats.malicious} malicious, ${item.stats.suspicious} suspicious · ${new Date(item.checked_at * 1000).toLocaleString()}`}
        {item.blocklist_engines?.length ? ` · Blocklist flags: ${item.blocklist_engines.join(", ")}` : ""}
        {item.evidence.map(id => <button key={id} className="evidence-ref" onClick={() => onEvidence(id)}>#{id}</button>)}
      </p>)}
    </>}
  </section>
}
