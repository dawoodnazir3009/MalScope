import { useEffect, useRef, useState } from "react"
import type { FormEvent, ReactNode } from "react"
import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BrowserRouter, Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom"
import { api, apiBlob } from "./api"
import { CallGraph } from "./CallGraph"
import { EvidencePanel } from "./EvidencePanel"
import { JobControls, JobTimeline, WorkerStatus, stageLabel } from "./JobLifecycle"
import { LiveConsole } from "./LiveConsole"
import { FlareMonitor } from "./FlareMonitor"
import { DynamicLab } from "./DynamicLab"
import { BinaryViewer } from "./BinaryViewer"
import { HexAnalysis } from "./HexAnalysis"
import { EntropyComparison } from "./EntropyComparison"
import { YaraLibrary } from "./YaraLibrary"
import { BehaviorLinks } from "./BehaviorLinks"
import { AttackTechniques, CopyButton, ExpandableGraph, FileIcon, Loading, ScanTerminal, ThreatSummary } from "./AnalysisWidgets"
import { AnalysisCharts, BarChart, CatalogCharts, ObservationChart, WarningIcon } from "./Visualizations"
import type { Analysis, BehaviorSignals, EvidenceBrief, EvidenceCoverage, Instruction, Intel, Job, JobEvent, NetworkCandidate, Sample } from "./api"
import "./style.css"
import "./glass.css"

const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
const hex = (value: number) => `0x${value.toString(16)}`
const active = (job?: Job) => job?.status === "queued" || job?.status === "running"

function ErrorMessage({ error }: { error: Error | null }) {
  return error && <p className="error" role="alert">{error.message}</p>
}

function Mark() {
  return <svg className="mark" width="34" height="34" viewBox="0 0 36 36" aria-hidden="true">
    <rect x="1" y="1" width="34" height="34" rx="9" fill="var(--mark-fill, #2e475e)" stroke="var(--mark-border, #a2bfd387)" />
    <path d="M18 7.5 27 12.7v10.6l-9 5.2-9-5.2V12.7Zm0 5.6 4.3 2.5v4.9L18 23l-4.3-2.5v-4.9Z" fill="none" stroke="var(--mark-stroke, #d5ecfa)" strokeWidth="1.4" />
  </svg>
}

function Wallpaper() {
  const wallpaper = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const layer = wallpaper.current
    if (!layer) return
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)")
    let frame = 0
    const update = () => {
      frame = 0
      const scroll = Math.max(0, window.scrollY)
      const offset = motion.matches ? 0 : 160 * scroll / (scroll + 400)
      layer.style.setProperty("--parallax-offset", `${offset}px`)
    }
    const onScroll = () => {
      if (!motion.matches && !frame) frame = window.requestAnimationFrame(update)
    }
    const onPreferenceChange = () => {
      if (frame) window.cancelAnimationFrame(frame)
      update()
    }
    update()
    window.addEventListener("scroll", onScroll, { passive: true })
    motion.addEventListener("change", onPreferenceChange)
    return () => {
      if (frame) window.cancelAnimationFrame(frame)
      window.removeEventListener("scroll", onScroll)
      motion.removeEventListener("change", onPreferenceChange)
    }
  }, [])
  return <div className="wallpaper" ref={wallpaper} aria-hidden="true">
    <div className="wallpaper-mark-track"><div className="wallpaper-mark"><Mark /></div></div>
  </div>
}

function Table({ headers, rows }: { headers: string[]; rows: ReactNode[][] }) {
  if (!rows.length) return <p className="muted">No entries.</p>
  return <div className="table-wrap"><table>
    <thead><tr>{headers.map(header => <th key={header}>{header}</th>)}</tr></thead>
    <tbody>{rows.map((row, index) => <tr key={index}>{row.map((cell, column) => <td key={column}>{cell}</td>)}</tr>)}</tbody>
  </table></div>
}

function Login({ signedIn }: { signedIn: () => void }) {
  const [showPassword, setShowPassword] = useState(false)
  const setup = useQuery({ queryKey: ["setup"], queryFn: () => api<{ required: boolean }>("/setup") })
  const firstAccount = setup.data?.required ?? false
  const mutation = useMutation({
    mutationFn: (data: FormData) => api<{ access_token: string }>(firstAccount ? "/setup" : "/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.fromEntries(data)),
    }),
    onSuccess: data => {
      sessionStorage.setItem("malscope-token", data.access_token)
      queryClient.removeQueries({ queryKey: ["setup"] })
      signedIn()
    },
  })
  return <div className="auth-layout">
    <Wallpaper />
    <main className="auth-main">
      <div className="auth-brand"><Mark /><strong>MalScope</strong></div>
      <section className="auth-form" aria-labelledby="auth-title">
        <h1 id="auth-title">{firstAccount ? "Create your admin account" : "Sign in to MalScope"}</h1>
        <p className="muted">{firstAccount ? "Set up the first account for this installation." : "Access your local malware analysis workspace."}</p>
        {setup.error && <div className="auth-error"><ErrorMessage error={setup.error} /><button type="button" className="secondary" onClick={() => void setup.refetch()}>Retry connection</button></div>}
        <form onSubmit={event => { event.preventDefault(); mutation.mutate(new FormData(event.currentTarget)) }}>
          <label htmlFor="username">Username</label>
          <input id="username" required maxLength={80} name="username" autoComplete="username" placeholder="Enter your username" />
          <label htmlFor="password">Password</label>
          <div className="password-field">
            <input id="password" required minLength={firstAccount ? 12 : 1} maxLength={256} name="password" type={showPassword ? "text" : "password"}
              autoComplete={firstAccount ? "new-password" : "current-password"} placeholder="Enter your password" aria-describedby={firstAccount ? "password-hint" : undefined} />
            <button type="button" className="password-toggle" aria-controls="password" onClick={() => setShowPassword(value => !value)}>{showPassword ? "Hide" : "Show"}</button>
          </div>
          {firstAccount && <p id="password-hint" className="muted">Use at least 12 characters.</p>}
          <ErrorMessage error={mutation.error} />
          <button className="auth-submit" disabled={setup.isPending || setup.isError || mutation.isPending}>
            {setup.isPending ? "Connecting…" : mutation.isPending ? "Please wait…" : firstAccount ? "Create account" : "Sign in"}
            <span aria-hidden="true">→</span>
          </button>
        </form>
      </section>
      <div className="auth-footer"><span className="status-dot" /> Local analysis workspace</div>
    </main>
    <div className="auth-visual" aria-hidden="true">
      <div className="scan-art"><div className="scan-ring ring-outer" /><div className="scan-ring ring-middle" /><div className="scan-ring ring-inner" /><div className="scan-core"><Mark /></div></div>
    </div>
  </div>
}

function Dashboard({ view = "Dashboard" }: { view?: "Dashboard" | "Static analysis" | "Threat intelligence" }) {
  const [filter, setFilter] = useState("")
  const query = useQuery({ queryKey: ["samples"], queryFn: () => api<Sample[]>("/samples") })
  const samples = query.data ?? []
  const matching = samples.filter(sample => `${sample.name} ${sample.sha256} ${sample.kind}`.toLowerCase().includes(filter.trim().toLowerCase()))
  return <>
    <div className={`page-title ${view === "Dashboard" ? "dashboard-hero" : ""}`}><div><h1>{view}</h1><p className="muted">{view === "Dashboard" ? "Triage samples and follow live analysis activity." : "Select a sample to open its results."}</p></div><Link className="button" to="/upload">Submit sample</Link></div>
    {view === "Dashboard" && <DashboardTriage samples={samples} />}
    {view === "Dashboard" && query.data && <div className="stats catalog-stats">
      <div className="panel"><span>Recent samples</span><strong>{samples.length}</strong></div>
      <div className="panel"><span>PE images</span><strong>{samples.filter(sample => sample.kind === "pe").length}</strong></div>
      <div className="panel"><span><WarningIcon /> Unreviewed</span><strong>{samples.filter(sample => sample.verdict === "unreviewed").length}</strong></div>
    </div>}
    {view === "Dashboard" && !!samples.length && <ExpandableGraph><CatalogCharts samples={samples} /></ExpandableGraph>}
    <section className="panel"><div className="page-title"><h2>Recent samples</h2>
      <input className="catalog-search" type="search" aria-label="Search samples" placeholder="Search name, type, or SHA-256" value={filter} onChange={event => setFilter(event.target.value)} />
    </div><ErrorMessage error={query.error} />
      {query.isPending ? <Loading>Loading samples…</Loading> : query.isError ? null : samples.length === 0
        ? <div className="empty-catalog"><h3>No samples yet</h3><p className="muted">Upload a sample to view its hashes and static findings.</p><Link to="/upload">Upload your first sample →</Link></div>
        : matching.length === 0 ? <p className="muted">No samples match your search.</p> : <Table headers={["Sample", "SHA-256", "Type", "Verdict", "First seen"]} rows={matching.map(sample => [
        <Link className="sample-link" to={`/samples/${sample.sha256}${view === "Dashboard" ? "" : `?tab=${view === "Static analysis" ? "static" : "intel"}`}`}><FileIcon kind={sample.kind} />{sample.name}</Link>,
        <span className="sample-hash"><code title={sample.sha256}>{sample.sha256.slice(0, 16)}…</code><CopyButton value={sample.sha256} label="Copy hash" /></span>,
        sample.kind, <span className={sample.verdict === "unreviewed" ? "job-pill job-queued" : "job-pill"}>{sample.verdict}</span>, new Date(sample.first_seen).toLocaleString(),
      ])} />}
    </section>
  </>
}

function DashboardTriage({ samples }: { samples: Sample[] }) {
  const [selected, setSelected] = useState("")
  const sample = samples.find(item => item.sha256 === selected) ?? samples[0]
  const jobs = useQuery({ queryKey: ["jobs"], queryFn: () => api<Job[]>("/jobs"), refetchInterval: 3000 })
  const recent = jobs.data ?? []
  const job = recent.find(item => item.sha256 === sample?.sha256 && item.kind === "flare" && item.status === "complete")
  const staticJob = recent.find(item => item.sha256 === sample?.sha256 && item.kind === "static")
  const local = useQuery({
    queryKey: ["static", sample?.sha256, staticJob?.id, staticJob?.status],
    queryFn: ({ signal }) => api<Analysis | null>(`/samples/${sample.sha256}/static`, { signal }),
    enabled: !!sample && !job,
  })
  const report = useQuery({
    queryKey: ["report", sample?.sha256, job?.id],
    queryFn: ({ signal }) => api<ReportDetail>(`/samples/${sample.sha256}/reports/${job?.id}`, { signal }),
    enabled: !!sample && !!job,
  })
  const result = report.data?.analysis ?? local.data ?? undefined
  const busy = !!sample && (job ? report.isPending : local.isPending)
  const activity = [...recent.filter(active), ...recent.filter(item => !active(item))].slice(0, 4)
  const observations = report.data?.analysis.observations
  const [evidence, setEvidence] = useState<{ run?: number; id: number }>()
  const observation = evidence && evidence.run === job?.id ? observations?.[evidence.id - 1] : undefined
  return <>
    <div className="triage-grid">
      <section className="panel dashboard-triage">
        {sample && <label>Sample in focus<select value={sample.sha256} onChange={event => setSelected(event.target.value)}>
          {samples.map(item => <option key={item.sha256} value={item.sha256}>{item.name} · {item.sha256.slice(0, 8)}</option>)}
        </select></label>}
        {sample && <div className="focus-actions">
          <FileIcon kind={sample.kind} /><span className="job-pill">{sample.kind}</span>
          <CopyButton key={sample.sha256} value={sample.sha256} label="Copy SHA-256" />
          <Link to={`/samples/${sample.sha256}?tab=${job ? `reports&run=${job.id}` : "static"}`}>{job ? "Open FLARE report" : "Open static analysis"}</Link>
        </div>}
        {busy && <Loading>Loading analysis findings…</Loading>}
        <ErrorMessage error={report.error ?? local.error} />
        <ThreatSummary data={result} signals={report.data?.behavior_signals} />
        {sample && <Link to={`/samples/${sample.sha256}?tab=intel`}>Check VirusTotal family candidates ↗</Link>}
      </section>
      <section className="panel dashboard-activity">
        {jobs.isPending && <Loading>Connecting to analysis history…</Loading>}
        <ErrorMessage error={jobs.error} />
        <ScanTerminal jobs={activity} />
        <Link to="/jobs">View job history →</Link>
      </section>
    </div>
    <AttackTechniques data={result} signals={report.data?.behavior_signals}
      onEvidence={job ? id => setEvidence({ run: job.id, id }) : undefined} />
    {!!observations?.length && <ExpandableGraph>
      <BehaviorLinks key={job?.id} observations={observations} onEvidence={id => setEvidence({ run: job?.id, id })} />
    </ExpandableGraph>}
    {observation && <div className="chart-inset" role="status">
      <strong>Observation #{evidence?.id} · {observation.category}</strong>
      <p><code>{observation.target}</code>{" "}<CopyButton key={evidence?.id} value={observation.target} label="Copy target" /></p>
      <p>{observation.detail}</p>
    </div>}
  </>
}

function Upload() {
  const [file, setFile] = useState<File>()
  const navigate = useNavigate()
  const cache = useQueryClient()
  const mutation = useMutation({
    mutationFn: (sample: File) => {
      const body = new FormData()
      body.append("file", sample)
      return api<Sample>("/samples", { method: "POST", body })
    },
    onSuccess: sample => {
      void cache.invalidateQueries({ queryKey: ["samples"] })
      navigate(`/samples/${sample.sha256}`, { state: { cached: sample.cached } })
    },
  })
  return <>
    <h1>Submit sample</h1>
    <form className="panel" onSubmit={event => { event.preventDefault(); if (file) mutation.mutate(file) }}>
      <div className="drop" onDragOver={event => event.preventDefault()} onDrop={event => {
        event.preventDefault()
        setFile(event.dataTransfer.files[0])
      }}>
        <h2>Drop a sample here</h2>
        <label>Choose a PE, script, or archive
          <input type="file" accept=".exe,.dll,.sys,.vbs,.js,.ps1,.bat,.cmd,.zip,.7z,.rar" onChange={event => setFile(event.target.files?.[0])} />
        </label>
        {file && <p>{file.name} · {file.size.toLocaleString()} bytes</p>}
      </div>
      <button disabled={!file || mutation.isPending}>{mutation.isPending ? "Uploading…" : "Upload and analyze"}</button>
      <ErrorMessage error={mutation.error} />
    </form>
  </>
}

function Intelligence({ sha256 }: { sha256: string }) {
  const query = useQuery({ queryKey: ["intel", sha256], queryFn: () => api<Intel>(`/samples/${sha256}/external`) })
  const [artifact, setArtifact] = useState("")
  const [selectedArtifacts, setSelectedArtifacts] = useState<string[]>([])
  const eligible = !!query.data?.can_publish_yara && (query.data.virustotal?.malicious ?? 0) > 0
  const artifactQuery = useQuery({
    queryKey: ["vt-yara-artifacts", sha256],
    queryFn: () => api<{ kind: string; value: string }[]>(`/samples/${sha256}/external/yara-artifacts`),
    enabled: eligible,
  })
  const cache = useQueryClient()
  const publish = useMutation({
    mutationFn: (artifacts: string[]) => api<{ filename: string; created: string[] }>(`/samples/${sha256}/external/yara-rule`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ artifacts }),
    }),
    onSuccess: () => cache.invalidateQueries({ queryKey: ["yara-library"] }),
  })
  if (query.isPending) return <Loading>Looking up the hash…</Loading>
  if (!query.data) return <ErrorMessage error={query.error} />
  const { links, virustotal, notice, lookup_status, configured, fetched_at, can_publish_yara } = query.data
  const labels: Record<NonNullable<Intel["lookup_status"]>, string> = {
    cached: "Cached report", fresh: "Report retrieved", unconfigured: "API key required",
    rejected: "Key rejected", denied: "Access denied", not_found: "Hash unknown",
    rate_limited: "Quota reached", unavailable: "Service unavailable",
  }
  const stats: Record<string, number | undefined> = virustotal?.stats ?? (virustotal ? { malicious: virustotal.malicious } : {})
  return <>
    <div className="page-title">
      <div><h2>VirusTotal file intelligence</h2><p className="muted">SHA-256 lookup</p></div>
      {lookup_status && <span className={`job-pill ${virustotal ? "job-complete" : "job-queued"}`} role="status">{labels[lookup_status]}</span>}
    </div>
    <div className="focus-actions"><code>{sha256}</code><CopyButton key={sha256} value={sha256} label="Copy SHA-256" /></div>
    {notice && <p role="status" className="chart-inset">{notice}</p>}
    {query.error && <ErrorMessage error={query.error} />}
    {virustotal && <>
      <div className="stats intel-stats">
        <div className="panel"><span>Malicious</span><strong>{virustotal.malicious} / {virustotal.total}</strong></div>
        <div className="panel"><span>Suspicious</span><strong>{stats.suspicious ?? "—"}</strong></div>
        <div className="panel"><span>Undetected</span><strong>{stats.undetected ?? "—"}</strong></div>
      </div>
      {virustotal.malicious > 0 && can_publish_yara && <section className="chart-inset">
        <h2>YARA rule from VirusTotal</h2>
        <p className="muted">The rule matches the original SHA-256 or all selected artifact strings. Choose distinctive strings from the file inspection.</p>
        {artifactQuery.isPending && <Loading>Loading rule artifacts…</Loading>}
        <ErrorMessage error={artifactQuery.error} />
        {artifactQuery.data?.length === 0 && <p>No eligible embedded artifacts were found in the saved analysis.</p>}
        {!!artifactQuery.data?.length && <div className="inline">
          <label>Embedded artifact<select value={artifact} onChange={event => setArtifact(event.target.value)}>
            <option value="">Select an artifact</option>
            {artifactQuery.data.filter(item => !selectedArtifacts.includes(item.value)).map(item =>
              <option key={item.value} value={item.value}>{item.kind} · {item.value}</option>)}
          </select></label>
          <button className="secondary compact" disabled={!artifact || selectedArtifacts.length >= 12 || publish.isPending} onClick={() => {
            setSelectedArtifacts([...selectedArtifacts, artifact])
            setArtifact("")
            publish.reset()
          }}>Add artifact</button>
        </div>}
        {!!selectedArtifacts.length && <ul className="evidence-findings">{selectedArtifacts.map(value => <li key={value}>
          <code>{value}</code>{" "}<button className="secondary compact" disabled={publish.isPending} onClick={() => {
            setSelectedArtifacts(selectedArtifacts.filter(item => item !== value))
            publish.reset()
          }}>Remove</button>
        </li>)}</ul>}
        <div className="focus-actions">
          <button disabled={!selectedArtifacts.length || publish.isPending || publish.isSuccess} onClick={() => publish.mutate(selectedArtifacts)}>
            {publish.isPending ? "Publishing…" : publish.isSuccess ? "Published to both" : "Add YARA rule to Local and FLARE"}
          </button>
          {publish.isSuccess && <Link to="/yara-rules">Open YARA Rules</Link>}
        </div>
        {publish.data && <p role="status">
          <code>{publish.data.filename}</code> {publish.data.created.length ? "is available" : "already exists"} in both libraries. FLARE loads it before its next job.
        </p>}
        <ErrorMessage error={publish.error} />
      </section>}
      <div className="chart-grid analysis-charts">
        <section className="chart-inset chart-card">
          <h2>Engine verdicts</h2>
          {virustotal.total ? <BarChart maximum={virustotal.total} items={Object.entries(stats).map(([label, value]) => ({
            label: label.replaceAll("-", " ").replaceAll("_", " "), value: value ?? 0, warning: label === "malicious" || label === "suspicious",
          }))} /> : <p className="muted">No engine verdicts were supplied.</p>}
        </section>
        <section className="chart-inset chart-card">
          <h2>Malware family candidates</h2>
          {virustotal.family_candidates?.length ? <BarChart items={virustotal.family_candidates.map(item => ({
            label: item.name, value: item.engines, display: `${item.engines} engines`,
          }))} /> : <p className="muted">No VirusTotal family labels were supplied.</p>}
        </section>
      </div>
      <Details values={{
        "VirusTotal last analysis": virustotal.last_analysis_date ? new Date(virustotal.last_analysis_date * 1000).toLocaleString() : "—",
        "Retrieved by MalScope": fetched_at ? new Date(fetched_at).toLocaleString() : "—",
        Tags: virustotal.tags.join(", ") || "—",
        "Malicious engines": virustotal.detecting_engines.join(", ") || "—",
      }} />
    </>}
    <div className="focus-actions intel-actions">
      <a href={links.virustotal} target="_blank" rel="noreferrer">Open VirusTotal ↗</a>
      <a href={links.anyrun} target="_blank" rel="noreferrer">Open ANY.RUN ↗</a>
      {configured && !virustotal && <button className="secondary compact" disabled={query.isFetching} onClick={() => void query.refetch()}>
        {query.isFetching ? "Checking…" : "Retry lookup"}
      </button>}
    </div>
  </>
}

function Details({ values }: { values: Record<string, ReactNode> }) {
  return <dl>{Object.entries(values).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value ?? "—"}</dd></div>)}</dl>
}

function Disassembly({ sample }: { sample: Sample }) {
  const [address, setAddress] = useState("")
  const [search, setSearch] = useState("")
  const query = useQuery({
    queryKey: ["disasm", sample.sha256, address], enabled: sample.kind === "pe",
    queryFn: () => api<Instruction[]>(`/samples/${sample.sha256}/disasm?n=500&addr=${encodeURIComponent(address)}`),
  })
  if (sample.kind !== "pe") return <p>Disassembly requires a PE sample.</p>
  function jump(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAddress(String(new FormData(event.currentTarget).get("address") ?? "").trim())
  }
  return <>
    <form className="inline" onSubmit={jump}><label>Hex RVA<input name="address" placeholder="0x1000" /></label><button>Jump</button>
      <label>Search instructions<input value={search} onChange={event => setSearch(event.target.value)} /></label></form>
    <ErrorMessage error={query.error} />
    {query.isPending ? <p>Decoding instructions…</p> : <Table headers={["RVA", "Bytes", "Mnemonic", "Operands"]} rows={(query.data ?? [])
      .filter(item => `${hex(item.rva)} ${item.mnemonic} ${item.operands} ${item.api ?? ""}`.toLowerCase().includes(search.toLowerCase()))
      .map(item => [<code>{hex(item.rva)}</code>, <code>{item.bytes}</code>, <code className="accent">{item.mnemonic}</code>, item.api
        ? <details><summary><code>{item.operands}</code></summary><code className="accent">{item.api}</code></details>
        : <code>{item.operands}</code>])} />}
  </>
}

function StaticPanel({ data, tab, signals }: { data: Analysis; tab: string; signals?: BehaviorSignals }) {
  const [filter, setFilter] = useState("")
  if (tab === "Imports / DLLs") return <>
    <label>Filter imports<input value={filter} onChange={event => setFilter(event.target.value)} /></label>
    <Table headers={["DLL", "Function", "Address", "Category", "Description"]} rows={data.imports.filter(item => `${item.dll} ${item.function}`.toLowerCase().includes(filter.toLowerCase())).map(item => [
      item.dll, item.function, hex(item.address), item.review ? <span className="badge">{item.category}</span> : "—", item.description ?? "—",
    ])} />
    <h2>Exports</h2><Table headers={["Name", "RVA", "Ordinal"]} rows={data.exports.map(item => [item.name || "—", hex(item.rva), item.ordinal])} />
  </>
  if (tab === "Strings") return <>
    <h2>Extracted indicators</h2>
    <Details values={Object.fromEntries(Object.entries(data.indicators).filter(([, values]) => values.length).map(([kind, values]) => [kind, values.join(", ")]))} />
    <label>Filter strings<input value={filter} onChange={event => setFilter(event.target.value)} /></label>
    <Table headers={["Encoding", "Offset", "Value"]} rows={Object.entries(data.strings).flatMap(([encoding, rows]) => rows
      .filter(item => item.value.toLowerCase().includes(filter.toLowerCase()))
      .map(item => [encoding, hex(item.offset), <code>{item.value}</code>]))} />
  </>
  const matches = data.yara ?? []
  const knownMatch = matches.some(match => match.tags.includes("exact_hash") && match.tags.includes("malware"))
  const potentialMatch = matches.some(match => match.tags.includes("potential_malware"))
  return <>
    <ThreatSummary data={data} signals={signals} />
    {(knownMatch || potentialMatch) && <div className={`analysis-warning ${knownMatch ? "analysis-warning-high" : ""}`}>
      <WarningIcon /><div><strong>{knownMatch ? "Known malware hash match" : "Potential malware"}</strong>
        <p>{knownMatch ? "YARA matched a documented malware hash." : "YARA matched static indicators that warrant review."}</p></div>
    </div>}
    <AnalysisCharts data={data} />
    <h2>YARA matches</h2>
    <Table headers={["Rule", "Rule file", "Tags", "Description"]} rows={matches.map(match => [match.rule, match.filename ?? "—", match.tags.join(", "), match.description])} />
    {data.pe ? <>
    <Details values={Object.fromEntries(Object.entries(data.pe).map(([key, value]) => [key.replaceAll("_", " "), String(value)]))} />
    <h2>PE sections</h2><Table headers={["Section", "RVA", "Raw size", "Virtual size", "Flags", "Entropy"]} rows={data.sections.map(section => [
      section.name, hex(section.rva), section.raw_size, section.virtual_size, section.flags,
      section.high_entropy ? <span className="badge">{section.entropy} · high</span> : section.entropy,
    ])} />
    <h2>Resources</h2><Table headers={["Type", "Name", "Language", "Size", "Entropy"]} rows={(data.resources ?? []).map(resource => [resource.type, resource.name, resource.language, resource.size, resource.entropy])} />
    </> : <p>PE headers and sections are available for executable images.</p>}
  </>
}

type SavedReport = { reports: (Job & { finished: string })[]; next_before: number | null }
type ReportDetail = { sample: Sample; job: Job & { finished: string }; analysis: Analysis; evidence_brief?: EvidenceBrief | null; job_events?: JobEvent[]; coverage?: EvidenceCoverage; behavior_signals?: BehaviorSignals; network_triage?: NetworkCandidate[] }

function Reports({ sha256 }: { sha256: string }) {
  const [search] = useSearchParams()
  const requested = Number(search.get("run"))
  const [before, setBefore] = useState<number>()
  const [chosen, setSelected] = useState<number>()
  const selected = chosen ?? (Number.isSafeInteger(requested) && requested > 0 ? requested : undefined)
  const [view, setView] = useState("Static")
  const history = useQuery({
    queryKey: ["reports", sha256, before],
    queryFn: () => api<SavedReport>(`/samples/${sha256}/reports${before ? `?before=${before}` : ""}`),
  })
  const report = useQuery({
    queryKey: ["report", sha256, selected],
    queryFn: () => api<ReportDetail>(`/samples/${sha256}/reports/${selected}`),
    enabled: selected !== undefined,
  })
  const saved = report.data
  const nextPage = history.data?.next_before
  function download(data: Blob, filename: string) {
    const url = URL.createObjectURL(data)
    const link = document.createElement("a")
    link.href = url
    link.download = filename
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  const exportIocs = useMutation({
    mutationFn: ({ format, jobId }: { format: "csv" | "stix"; jobId: number }) =>
      apiBlob(`/samples/${sha256}/reports/${jobId}/observables?format=${format}`),
    onSuccess: (data, { format, jobId }) => download(data, `malscope-${sha256}-${jobId}-observables.${format === "csv" ? "csv" : "stix.json"}`),
  })
  return <>
    <h2>Saved reports</h2>
    <ErrorMessage error={history.error} />
    {history.isPending ? <Loading>Loading reports…</Loading> : <Table headers={["Analysis", "Completed", "Report"]} rows={(history.data?.reports ?? []).map(job => [
      `#${job.id} · ${job.kind === "flare_demo" ? "Dynamic demo" : job.kind === "flare" ? "FLARE" : "Local static"}`, new Date(job.finished).toLocaleString(), <button className="secondary" onClick={() => { setSelected(job.id); setView("Static") }}>View report</button>,
    ])} />}
    <div className="inline">
      {before && <button className="secondary" onClick={() => setBefore(undefined)}>Newest reports</button>}
      {nextPage && <button className="secondary" onClick={() => setBefore(nextPage)}>Older reports</button>}
    </div>
    <ErrorMessage error={report.error} />
    {selected !== undefined && report.isPending && <Loading>Loading report…</Loading>}
    {saved && <section className="panel">
      <div className="page-title"><h2>Report #{saved.job.id}</h2><div className="live-toolbar">
        {saved.job.kind === "flare_demo" && <Link to={`/dynamic?run=${saved.job.id}`}>Open performance</Link>}
        <button onClick={() => download(new Blob([JSON.stringify(saved, null, 2)], { type: "application/json" }), `malscope-${sha256}-report-${saved.job.id}.json`)}>Download JSON</button>
        <button className="secondary" disabled={exportIocs.isPending} onClick={() => exportIocs.mutate({ format: "csv", jobId: saved.job.id })}>Export IOC CSV</button>
        <button className="secondary" disabled={exportIocs.isPending} onClick={() => exportIocs.mutate({ format: "stix", jobId: saved.job.id })}>Export STIX</button>
      </div></div>
      <ErrorMessage error={exportIocs.error} />
      {saved.job.original_filename && <p className="muted">Submitted as <code>{saved.job.original_filename}</code></p>}
      <div className="tabs" aria-label="Report sections">{["Static", "Imports / DLLs", "Strings"].map(name => <button key={name} aria-pressed={view === name} onClick={() => setView(name)}>{name}</button>)}</div>
      <StaticPanel key={`${saved.job.id}-${view}`} data={saved.analysis} tab={view} signals={saved.behavior_signals} />
      {saved.job.kind === "static" && <AttackTechniques data={saved.analysis} />}
      {["flare", "flare_demo"].includes(saved.job.kind) && <div>
        <h2>{saved.job.kind === "flare_demo" ? "Demo behavior observations" : "Imported behavior observations"}</h2>
        {saved.analysis.observation_note && <p className="muted">{saved.analysis.observation_note}</p>}
        <ObservationChart observations={saved.analysis.observations ?? []} />
        <EvidencePanel key={saved.job.id} sha256={sha256} jobId={saved.job.id} observations={saved.analysis.observations ?? []}
          saved={saved.evidence_brief} enableAgent={saved.job.kind === "flare"} events={saved.job_events} coverage={saved.coverage}
          signals={saved.behavior_signals} reputation={saved.analysis.ip_reputation} analysis={saved.analysis} candidates={saved.network_triage} />
        {saved.analysis.observations?.length ? <Table headers={["Time", "Source", "Category", "Target", "Detail"]}
          rows={saved.analysis.observations.map(item => [item.timestamp, item.source === "sysmon" ? "Sysmon" : item.source === "demo" ? "Demo" : "Recorded", item.category, item.target, item.detail])} />
          : <p className="muted">FLARE returned static findings only. No recorded behavior was attached.</p>}
      </div>}
    </section>}
  </>
}

const tabs = ["Overview", "External Intel", "Static", "Imports / DLLs", "Strings", "Hex Analysis", "Disassembly", "Call Graph", "Reports"]
const tabKeys = ["overview", "intel", "static", "imports", "strings", "hex", "disassembly", "call-graph", "reports"]

function SampleDetail() {
  const { sha256 = "" } = useParams()
  const routeLocation = useLocation()
  const [search, setSearch] = useSearchParams()
  const tab = tabs[tabKeys.indexOf(search.get("tab") ?? "")] ?? "Overview"
  const cache = useQueryClient()
  const query = useQuery({
    queryKey: ["sample", sha256],
    queryFn: () => api<Sample>(`/samples/${sha256}`),
    refetchInterval: query => query.state.data?.jobs?.some(active) ? 1500 : false,
  })
  const job = query.data?.jobs?.find(active)
  const staticJob = query.data?.jobs?.find(item => item.kind === "static")
  const flareJob = query.data?.jobs?.find(item => item.kind === "flare")
  const flare = useQuery({ queryKey: ["flare-status"], queryFn: () => api<{ enabled: boolean }>("/flare/status") })
  const analysis = useQuery({
    queryKey: ["static", sha256, staticJob?.id, staticJob?.status],
    queryFn: () => api<Analysis | null>(`/samples/${sha256}/static`),
    enabled: !!query.data && ["Static", "Imports / DLLs", "Strings"].includes(tab),
  })
  useEffect(() => {
    if (!job || !active(job)) return
    const socket = new WebSocket(`${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws/jobs/${job.id}`)
    socket.onopen = () => socket.send(sessionStorage.getItem("malscope-token") ?? "")
    socket.onmessage = () => void cache.invalidateQueries({ queryKey: ["sample", sha256] })
    return () => socket.close()
  }, [job?.id, job?.status, sha256, cache])
  const rerun = useMutation({
    mutationFn: () => api(`/samples/${sha256}/reanalyze`, { method: "POST" }),
    onSuccess: () => cache.invalidateQueries({ queryKey: ["sample", sha256] }),
  })
  const sendToFlare = useMutation({
    mutationFn: () => api(`/samples/${sha256}/flare`, { method: "POST" }),
    onSuccess: () => cache.invalidateQueries({ queryKey: ["sample", sha256] }),
  })
  if (query.isPending) return <Loading>Loading sample…</Loading>
  const sample = query.data
  if (!sample) return <ErrorMessage error={query.error} />
  return <>
    <div className="page-title"><div><h1 className="sample-link"><FileIcon kind={sample.kind} />{sample.name}</h1><p className="muted">{sample.kind.toUpperCase()} · {sample.size.toLocaleString()} bytes · <span className="job-pill">{sample.verdict}</span></p></div>
      <div className="inline">
        <button disabled={rerun.isPending || active(staticJob)} onClick={() => rerun.mutate()}>Re-analyze</button>
        {flare.data?.enabled && <button className="secondary" disabled={sendToFlare.isPending || active(flareJob)}
          onClick={() => sendToFlare.mutate()}>Send to FLARE</button>}
      </div>
    </div>
    <ErrorMessage error={rerun.error} />
    <ErrorMessage error={sendToFlare.error} />
    {routeLocation.state?.cached && <p role="status">This SHA-256 is already in the catalog. Showing the saved analysis.</p>}
    {staticJob?.error && <p className="error" role="alert">{staticJob.error}</p>}
    {flareJob && <div className="live-toolbar">{flareJob.error && <p className="error" role="alert">{flareJob.error}</p>}
      <JobControls job={flareJob} /><Link to={`/jobs?job=${flareJob.id}`}>View stages</Link>
    </div>}
    <ScanTerminal jobs={[staticJob, flareJob].filter((item): item is Job => !!item)} />
    <nav className="tabs" aria-label="Sample detail">{tabs.map((name, index) => <button key={name} aria-pressed={tab === name} onClick={() => setSearch({ tab: tabKeys[index] }, { replace: true })}>{name}</button>)}</nav>
    <section className="panel">
      {tab === "Overview" && <Details values={{ ...Object.fromEntries([["SHA-256", sample.sha256], ["SHA-1", sample.sha1], ["MD5", sample.md5], ["Imphash", sample.imphash]].map(([label, hash]) => [label, hash ? <><code>{hash}</code>{" "}<CopyButton key={hash} value={hash} label={`Copy ${label}`} /></> : "—"])), "First seen": new Date(sample.first_seen).toLocaleString() }} />}
      {tab === "External Intel" && <Intelligence key={sha256} sha256={sha256} />}
      {tab === "Hex Analysis" && <><Link to={`/entropy-heatmap?before=${sha256}`}>Compare with a post-execution artifact →</Link>
        <BinaryViewer key={sha256} sha256={sha256} /></>}
      {tab === "Disassembly" && <Disassembly sample={sample} />}
      {tab === "Call Graph" && (sample.kind === "pe" ? <ExpandableGraph><CallGraph key={sha256} sha256={sha256} pe /></ExpandableGraph> : <CallGraph sha256={sha256} pe={false} />)}
      {tab === "Reports" && <Reports key={`${sha256}-${staticJob?.id}-${staticJob?.status}-${flareJob?.id}-${flareJob?.status}`} sha256={sha256} />}
      {["Static", "Imports / DLLs", "Strings"].includes(tab) && <>
        <ErrorMessage error={analysis.error} />
        {analysis.data ? <><StaticPanel key={tab} tab={tab} data={analysis.data} />{tab === "Static" && <AttackTechniques data={analysis.data} />}</>
          : analysis.isPending ? <Loading>Loading results…</Loading> : !analysis.error && <p>No saved result yet.</p>}
      </>}
    </section>
  </>
}

function ReportIndex() {
  const jobs = useQuery({
    queryKey: ["jobs"], queryFn: () => api<Job[]>("/jobs"),
    refetchInterval: query => query.state.data?.some(active) ? 1500 : false,
  })
  const samples = useQuery({ queryKey: ["samples"], queryFn: () => api<Sample[]>("/samples") })
  const names = new Map((samples.data ?? []).map(sample => [sample.sha256, sample.name]))
  const completed = (jobs.data ?? []).filter(job => job.status === "complete" && job.sha256)
  return <><h1>Reports</h1><section className="panel">
    <h2>Recently completed analyses</h2>
    <ErrorMessage error={jobs.error} />
    {jobs.isPending ? <Loading>Loading reports…</Loading> : jobs.data && <Table headers={["Run", "Sample", "Type", "Report"]} rows={completed.map(job => [
      `#${job.id}`, <Link to={`/samples/${job.sha256}?tab=reports`}>{job.original_filename ?? names.get(job.sha256!) ?? job.sha256}</Link>,
      <span className="job-pill job-complete">{job.kind === "flare" ? "FLARE" : job.kind === "flare_demo" ? "Demo" : "Static"}</span>,
      <Link to={`/samples/${job.sha256}?tab=reports&run=${job.id}`}>Open report</Link>,
    ])} />}
  </section></>
}

function History() {
  const search = useLocation().search
  const selected = Number(new URLSearchParams(search).get("job"))
  const query = useQuery({
    queryKey: ["jobs"], queryFn: () => api<Job[]>("/jobs"),
    refetchInterval: query => query.state.data?.some(active) ? 1500 : false,
  })
  return <><h1>Job history</h1><WorkerStatus />{selected > 0 && <JobTimeline key={selected} id={selected} />}<section className="panel">
    <ErrorMessage error={query.error} />
    {query.isPending ? <p>Loading jobs…</p> : <Table headers={["Job", "Sample", "Status", "Created", "Details"]} rows={(query.data ?? []).map(job => [
      <Link to={`/jobs?job=${job.id}`}>#{job.id} {job.kind}</Link>, <Link to={`/samples/${job.sha256}`}>{job.sha256?.slice(0, 16)}…</Link>,
      <span className={`job-pill job-${job.status}`}>{stageLabel(job.stage ?? job.status)}</span>, new Date(job.created).toLocaleString(), job.error ?? (job.lease_expired ? "Awaiting retry" : "—"),
    ])} />}
  </section></>
}

function Account() {
  const [validation, setValidation] = useState("")
  const password = useMutation({
    mutationFn: (body: { current_password: string; new_password: string }) => api<{ access_token: string }>("/auth/password", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    }),
    onSuccess: response => sessionStorage.setItem("malscope-token", response.access_token),
  })
  return <><h1>Account</h1><section className="panel">
    <h2>Change password</h2>
    <form onSubmit={event => {
      event.preventDefault()
      const form = event.currentTarget
      const fields = new FormData(form)
      const current_password = String(fields.get("current"))
      const new_password = String(fields.get("new"))
      if (new_password !== fields.get("confirm")) {
        setValidation("The new passwords do not match.")
        return
      }
      setValidation("")
      password.mutate({ current_password, new_password }, { onSuccess: () => form.reset() })
    }}>
      <label>Current password<input name="current" type="password" required autoComplete="current-password" maxLength={256} /></label>
      <label>New password<input name="new" type="password" required autoComplete="new-password" minLength={12} maxLength={256} /></label>
      <label>Confirm new password<input name="confirm" type="password" required autoComplete="new-password" minLength={12} maxLength={256} /></label>
      <p className="muted">Use at least 12 characters.</p>
      <button disabled={password.isPending}>Change password</button>
      {validation && <p role="alert" className="error">{validation}</p>}
      <ErrorMessage error={password.error} />
      {password.isSuccess && <p role="status">Password updated. Previous sign-ins have expired.</p>}
    </form>
  </section></>
}

function PageBack() {
  const navigate = useNavigate()
  const { pathname } = useLocation()
  if (pathname === "/") return null
  const hasPreviousPage = (window.history.state?.idx ?? 0) > 0
  return <div className="page-back">
    <button className="secondary compact" type="button" onClick={() => {
      if (hasPreviousPage) navigate(-1)
      else navigate("/", { replace: true })
    }}><span aria-hidden="true">←</span> Back</button>
  </div>
}

function App() {
  const [signedIn, setSignedIn] = useState(() => !!sessionStorage.getItem("malscope-token"))
  const [menuOpen, setMenuOpen] = useState(false)
  useEffect(() => {
    const signOut = () => { queryClient.clear(); setSignedIn(false) }
    window.addEventListener("malscope-session-ended", signOut)
    return () => window.removeEventListener("malscope-session-ended", signOut)
  }, [])
  if (!signedIn) return <Login signedIn={() => setSignedIn(true)} />
  return <div className="layout">
    <Wallpaper />
    <aside><Link className="brand" to="/" onClick={() => setMenuOpen(false)}><Mark />MalScope</Link>
    <button type="button" className="secondary mobile-menu-toggle" aria-expanded={menuOpen} aria-controls="portal-navigation"
      onClick={() => setMenuOpen(open => !open)}>{menuOpen ? "Close menu" : "Menu"}</button>
    <nav id="portal-navigation" className={menuOpen ? "mobile-menu-open" : undefined} aria-label="Main navigation"
      onClick={event => { if ((event.target as HTMLElement).closest("a")) setMenuOpen(false) }}>
      <NavLink end to="/"><span aria-hidden="true">▦</span> Dashboard</NavLink>
      <NavLink to="/upload"><span aria-hidden="true">↑</span> Submit sample</NavLink>
      <NavLink to="/static-analysis"><span aria-hidden="true">⌕</span> Static analysis</NavLink>
      <NavLink to="/dynamic-analysis"><span aria-hidden="true">▥</span> Dynamic analysis</NavLink>
      <NavLink to="/entropy-heatmap"><span aria-hidden="true">▧</span> Entropy Heatmap</NavLink>
      <NavLink to="/hex-analysis"><span aria-hidden="true">#</span> Hex Analysis</NavLink>
      <NavLink to="/yara-rules"><span aria-hidden="true">≔</span> YARA Rules</NavLink>
      <NavLink to="/threat-intelligence"><span aria-hidden="true">◇</span> Threat intelligence</NavLink>
      <NavLink to="/reports"><span aria-hidden="true">▤</span> Reports</NavLink>
      <NavLink to="/jobs"><span aria-hidden="true">◷</span> Job history</NavLink><NavLink to="/live"><span aria-hidden="true">▣</span> Live Lab</NavLink>
      <NavLink to="/account">Account</NavLink>
    </nav><button className="secondary sign-out" onClick={() => {
      setMenuOpen(false)
      sessionStorage.removeItem("malscope-token")
      queryClient.clear()
      setSignedIn(false)
    }}>Sign out</button></aside>
    <div className="workspace"><div className="warning"><WarningIcon /> <span>Malware samples · Handle with care</span></div><main>
      <PageBack />
      <Routes><Route path="/" element={<Dashboard />} /><Route path="/upload" element={<Upload />} />
        <Route path="/static-analysis" element={<Dashboard key="static" view="Static analysis" />} />
        <Route path="/threat-intelligence" element={<Dashboard key="intel" view="Threat intelligence" />} />
        <Route path="/reports" element={<ReportIndex />} />
        <Route path="/dynamic-analysis" element={<FlareMonitor />} />
        <Route path="/entropy-heatmap" element={<EntropyComparison />} />
        <Route path="/hex-analysis" element={<HexAnalysis />} />
        <Route path="/yara-rules" element={<YaraLibrary />} />
        <Route path="/account" element={<Account />} />
        <Route path="/samples/:sha256" element={<SampleDetail />} /><Route path="/jobs" element={<History />} /><Route path="/dynamic" element={<DynamicLab />} /><Route path="/live" element={<LiveConsole />} /><Route path="/flare-monitor" element={<FlareMonitor />} />
        <Route path="*" element={<Navigate replace to="/" />} /></Routes>
    </main></div>
  </div>
}

createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={queryClient}><BrowserRouter><App /></BrowserRouter></QueryClientProvider>,
)
