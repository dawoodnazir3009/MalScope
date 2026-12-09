import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { api } from "./api"
import { CopyButton, Loading } from "./AnalysisWidgets"

type Scope = "local" | "flare"
type RuleFile = {
  filename: string
  source: string
  version: string
  error: string | null
  rules: { name: string; description: string; tags: string[] }[]
}
type Library = {
  scopes: Record<Scope, { revision: string; files: RuleFile[] }>
  worker_revision: string | null
  worker_online: boolean
  worker_persisted: boolean
  can_edit: boolean
}
type Draft = { scope: Scope; filename: string; source: string; version?: string }
const labels = { local: "Local", flare: "FLARE" }

export function YaraLibrary() {
  const cache = useQueryClient()
  const [filter, setFilter] = useState("")
  const [draft, setDraft] = useState<Draft>()
  const [notice, setNotice] = useState("")
  const [deletePending, setDeletePending] = useState(false)
  const catalog = useQuery({
    queryKey: ["yara-library"], queryFn: () => api<Library>("/yara-rules"), refetchInterval: 5000,
  })
  const save = useMutation({
    mutationFn: ({ draft: rule, remove }: { draft: Draft; remove?: boolean }) => {
      const path = `/yara-rules/${rule.scope}`
      if (remove) return api<void>(`${path}/${encodeURIComponent(rule.filename)}?version=${rule.version}`, { method: "DELETE" })
      return api<void>(rule.version ? `${path}/${encodeURIComponent(rule.filename)}` : path, {
        method: rule.version ? "PUT" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(rule.version ? { source: rule.source, version: rule.version } : { filename: rule.filename, source: rule.source }),
      })
    },
    onSuccess: async (_, { draft: rule, remove }) => {
      setNotice(`${labels[rule.scope]} rule file ${remove ? "deleted" : "saved"}. New analyses use the updated library.`)
      setDraft(undefined)
      setDeletePending(false)
      await cache.invalidateQueries({ queryKey: ["yara-library"] })
    },
  })
  const data = catalog.data
  const matchingRevision = !!data && data.worker_revision === data.scopes.flare.revision
  const synchronized = !!data && data.worker_online && matchingRevision && data.worker_persisted
  const status = !data?.worker_online ? "Worker offline" : synchronized ? "Guest files synchronized" :
    matchingRevision ? "Worker loaded rules · disk sync unconfirmed" : data.worker_revision ? "Changes pending" : "Worker update required"

  function open(next: Draft) {
    setDraft(next)
    setDeletePending(false)
    setNotice("")
    save.reset()
  }

  return <>
    <div className="page-title"><div><h1>YARA Rules</h1>
      <p className="muted">Manage separate rule libraries for the Windows PC and FLARE worker.</p></div>
      {data && <span className={`job-pill ${synchronized ? "job-complete" : "job-queued"}`} role="status">{status}</span>}
    </div>
    {catalog.isPending && <Loading>Loading rule libraries…</Loading>}
    {catalog.error && <p className="error" role="alert">{catalog.error.message}</p>}
    {notice && <p className="chart-inset" role="status">{notice}</p>}
    {data && <>
      <p className="muted">FLARE validates and writes rules to <code>infra/yara_rules/synced</code> inside the VM before claiming new jobs. Saved reports retain their original results.</p>
      {!data.can_edit && <p className="muted">Administrator access is required to change files.</p>}
      <label>Filter rules<input type="search" value={filter} onChange={event => setFilter(event.target.value)} placeholder="Filename, rule name, or tag" /></label>
      <div className="yara-libraries">
        {(["local", "flare"] as const).map(scope => {
          const group = data.scopes[scope]
          const needle = filter.trim().toLowerCase()
          const visible = group.files.filter(file =>
            [file.filename, ...file.rules.flatMap(rule => [rule.name, ...rule.tags])].some(value => value.toLowerCase().includes(needle)))
          return <section className={`panel yara-library yara-${scope}`} key={scope}>
            <div className="page-title">
              <h2><span className={`yara-scope yara-${scope}`}>{labels[scope]}</span> {group.files.length} files</h2>
              {data.can_edit && <button className="secondary compact" disabled={save.isPending} onClick={() =>
                open({ scope, filename: "", source: "" })}>Add {labels[scope]} file</button>}
            </div>
            {!visible.length && <p className="muted">{needle ? "No matching rules." : "No rule files."}</p>}
            {visible.map(file => <details className="chart-inset yara-file" key={file.filename} open>
              <summary><strong>{file.filename}</strong> <span className="muted">· {file.rules.length} rules</span></summary>
              {file.error && <p className="error">{file.error}</p>}
              <ul>{file.rules.map(rule => <li key={rule.name}>
                <strong>{rule.name}</strong>{" "}
                {rule.tags.map(tag => <span className={`job-pill ${["malware", "exact_hash"].includes(tag) ? "job-failed" : tag === "potential_malware" ? "job-queued" : ""}`} key={tag}>{tag}</span>)}
                {rule.description && <p className="muted">{rule.description}</p>}
              </li>)}</ul>
              <button className="secondary compact" disabled={save.isPending} onClick={() => open({ ...file, scope })}>{data.can_edit ? "Edit file" : "View source"}</button>
            </details>)}
          </section>
        })}
      </div>
    </>}
    {draft && data && <section className={`panel yara-editor yara-${draft.scope}`}>
      <div className="page-title">
        <h2>{draft.version ? draft.filename : "New YARA file"} <span className={`yara-scope yara-${draft.scope}`}>{labels[draft.scope]}</span></h2>
        <button className="secondary compact" disabled={save.isPending} onClick={() => setDraft(undefined)}>Close</button>
      </div>
      <form onSubmit={event => { event.preventDefault(); if (data.can_edit) save.mutate({ draft }) }}>
        {!draft.version && <label>Filename<input required maxLength={64} value={draft.filename} placeholder="my_rules.yar"
          onChange={event => setDraft({ ...draft, filename: event.target.value })} /></label>}
        <label>Rule source<textarea autoFocus spellCheck={false} required readOnly={!data.can_edit}
          value={draft.source} rows={15} onChange={event => setDraft({ ...draft, source: event.target.value })} /></label>
        {save.error && <p className="error" role="alert">{save.error.message}</p>}
        <div className="focus-actions">
          {data.can_edit && <button type="submit" disabled={save.isPending}>Validate and save</button>}
          {draft.source && <CopyButton key={`${draft.scope}/${draft.filename}`} value={draft.source} label="Copy source" />}
          {data.can_edit && draft.version && <button type="button" className="secondary compact"
            disabled={save.isPending} onClick={() => setDeletePending(true)}>Delete file</button>}
        </div>
        {deletePending && <div className="analysis-warning">
          <p>Delete <strong>{draft.filename}</strong> from {labels[draft.scope]}?</p>
          <button type="button" className="secondary compact" disabled={save.isPending}
            onClick={() => save.mutate({ draft, remove: true })}>Confirm deletion</button>
          <button type="button" className="secondary compact" disabled={save.isPending} onClick={() => setDeletePending(false)}>Keep file</button>
        </div>}
      </form>
    </section>}
  </>
}
