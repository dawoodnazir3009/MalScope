import { useQuery } from "@tanstack/react-query"
import { Link, useSearchParams } from "react-router-dom"
import { Loading } from "./AnalysisWidgets"
import { EntropyHeatmap, useFileEntropy } from "./BinaryViewer"
import { api } from "./api"
import type { Sample } from "./api"

const validHash = (value: string | null) => value && /^[a-f0-9]{64}$/.test(value) ? value : ""

export function EntropyComparison() {
  const [search, setSearch] = useSearchParams()
  const catalog = useQuery({ queryKey: ["samples"], queryFn: () => api<Sample[]>("/samples") })
  const samples = catalog.data ?? []
  const before = validHash(search.get("before")) || samples[0]?.sha256 || ""
  const after = validHash(search.get("after"))
  const original = useFileEntropy(before, true)
  const artifact = useFileEntropy(after, true)
  const a = original.data?.file_entropy
  const b = artifact.data?.file_entropy
  const delta = a != null && b != null ? Number((b - a).toFixed(3)) : null

  function options(selected: string) {
    return <>
      {selected && !samples.some(sample => sample.sha256 === selected) && <option value={selected}>{selected.slice(0, 16)}…</option>}
      {samples.map(sample => <option value={sample.sha256} key={sample.sha256}>{sample.name} · {sample.sha256.slice(0, 10)}</option>)}
    </>
  }

  function setFile(key: "before" | "after", value: string) {
    const next = new URLSearchParams(search)
    if (value) next.set(key, value)
    else next.delete(key)
    if (key === "after" && before) next.set("before", before)
    setSearch(next, { replace: true })
  }

  function panel(title: string, sha: string, query: ReturnType<typeof useFileEntropy>, empty: string) {
    const data = query.data
    return <section className="panel">
      <h2>{title}</h2>
      {!sha && <p className="muted">{empty}</p>}
      {sha && query.isPending && <Loading>Calculating entropy…</Loading>}
      {query.error && <p className="error" role="alert">{query.error.message}</p>}
      {data && <>
        <p className="entropy-total"><strong>{data.file_entropy == null ? "—" : data.file_entropy.toFixed(3)}</strong> bits per byte · whole file</p>
        <p className="muted">{data.size.toLocaleString()} bytes</p>
        {data.plot_png && <figure className="entropy-plot">
          <img src={`data:image/png;base64,${data.plot_png}`} alt={`Matplotlib heatmap for ${title.toLowerCase()} showing entropy by file offset on a 0 to 8 scale`} />
          <figcaption className="muted">Matplotlib · read blocks from left to right, then from top to bottom.</figcaption>
        </figure>}
        {data.plot_error && <p className="error" role="status">{data.plot_error}</p>}
        <details open={!data.plot_png}>
          <summary>Interactive block values</summary>
          <EntropyHeatmap key={sha} data={data} />
        </details>
        <h3>Packing assessment</h3>
        <p><span className={`job-pill ${data.packing.label === "Likely packed" ? "job-queued" : ""}`}>{data.packing.label}</span></p>
        <p className="muted">{data.packing.reason}</p>
        <div className="focus-actions">
          <Link to={`/samples/${sha}?tab=hex`}>Open hex viewer</Link>
          {data.packing.label === "Undetermined" && <button className="secondary compact" disabled={query.isFetching} onClick={() => void query.refetch()}>Recheck packing</button>}
        </div>
      </>}
    </section>
  }

  return <>
    <div className="page-title"><div><h1>Entropy Heatmap</h1>
      <p className="muted">Compare the original file with an artifact collected after execution. Entropy is measured from file bytes on a scale of 0–8.</p>
    </div><Link className="button" to="/upload">Submit sample or artifact</Link></div>
    {catalog.isPending && <Loading>Loading samples…</Loading>}
    {catalog.error && <p className="error" role="alert">{catalog.error.message}</p>}
    <section className="panel">
      <div className="entropy-comparison-controls">
        <label>Original sample<select value={before} onChange={event => setFile("before", event.target.value)} disabled={!samples.length && !before}>
          <option value="" disabled>Select a sample</option>{options(before)}
        </select></label>
        <label>Post-execution artifact<select value={after} onChange={event => setFile("after", event.target.value)} disabled={!samples.length && !after}>
          <option value="">Select a captured artifact</option>{options(after)}
        </select></label>
      </div>
      <p className="muted">The comparison uses your selected files. FLARE reports can describe file activity, while this page needs the captured artifact bytes to measure post-execution entropy.</p>
      {delta !== null && <p><strong>After minus before:</strong> {delta > 0 ? "+" : ""}{delta.toFixed(3)} bits per byte.
        {before === after && " Both selections reference the same SHA-256."}</p>}
    </section>
    <div className="entropy-comparison-grid">
      {panel("Before execution", before, original, "Select an original sample to show its entropy.")}
      {panel("After execution", after, artifact, "No post-execution artifact selected.")}
    </div>
    <p className="muted">Packing labels are heuristic. Compression and encryption can also produce high entropy, and some packers leave low-entropy sections.</p>
  </>
}
