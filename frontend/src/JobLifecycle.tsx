import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { api } from "./api"
import type { Job, WorkerHealth } from "./api"

const stages: Record<string, string> = {
  queued: "Queued", downloading: "Downloading", verified: "Verified", analyzing: "Analyzing",
  saving: "Saving report", report_saved: "Report saved", complete: "Complete", failed: "Failed", canceled: "Canceled",
}

export function stageLabel(stage: string) {
  return stages[stage] ?? stage
}

export function WorkerStatus() {
  const query = useQuery({
    queryKey: ["flare-health"], queryFn: () => api<WorkerHealth>("/flare/status"), refetchInterval: 5000,
  })
  const health = query.data
  if (query.isPending) return <p>Checking FLARE worker…</p>
  if (query.error) return <p className="error" role="alert">{query.error.message}</p>
  if (!health) return null
  return <div className="worker-health" role="status">
    <span className={`job-pill ${health.online ? "job-complete" : "job-queued"}`}>
      {health.online ? "Worker checked in" : health.enabled ? "Waiting for worker" : "Worker setup required"}
    </span>
    {health.last_seen && <span className="muted">Last check-in {new Date(health.last_seen).toLocaleString()}{health.address ? ` · ${health.address}` : ""}</span>}
    {health.enabled && !health.online && <span className="muted">Start the updated worker in FLARE to pick up queued jobs.</span>}
  </div>
}

export function JobControls({ job }: { job: Job }) {
  const cache = useQueryClient()
  const changed = useMutation({
    mutationFn: (action: "cancel" | "retry") => api(`/jobs/${job.id}/${action}`, { method: "POST" }),
    onSuccess: () => Promise.all([
      cache.invalidateQueries({ queryKey: ["jobs"] }),
      cache.invalidateQueries({ queryKey: ["sample"] }),
      cache.invalidateQueries({ queryKey: ["job", job.id] }),
    ]),
  })
  if (job.kind !== "flare") return null
  const action = ["queued", "running"].includes(job.status) ? "cancel" : ["failed", "canceled"].includes(job.status) ? "retry" : null
  return <>
    {action && <button className="secondary" disabled={changed.isPending} onClick={() => changed.mutate(action)}>
      {action === "cancel" ? "Cancel" : "Retry"}
    </button>}
    {changed.error && <p role="alert" className="error">{changed.error.message}</p>}
  </>
}

export function JobTimeline({ id }: { id: number }) {
  const query = useQuery({
    queryKey: ["job", id], queryFn: () => api<Job>(`/jobs/${id}`),
    refetchInterval: query => ["queued", "running"].includes(query.state.data?.status ?? "") ? 1500 : false,
  })
  const job = query.data
  return <section className="panel">
    <div className="page-title"><h2>Job #{id} activity</h2>{job && <JobControls job={job} />}</div>
    {query.error && <p role="alert" className="error">{query.error.message}</p>}
    {query.isPending && <p>Loading job activity…</p>}
    {job?.lease_expired && <p className="muted">The last attempt expired. FLARE will retry when it reconnects.</p>}
    {job && !job.events?.length && <p className="muted">No stage history for this job.</p>}
    <ol className="recorded-timeline">{job?.events?.map((event, index) => <li key={index}>
      <span className="muted">{new Date(event.timestamp).toLocaleString()}</span>
      <strong>{stageLabel(event.stage)}</strong>{event.detail && <p>{event.detail}</p>}
    </li>)}</ol>
  </section>
}
