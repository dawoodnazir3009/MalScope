import { useQuery } from "@tanstack/react-query"
import { Link, useSearchParams } from "react-router-dom"
import { api } from "./api"
import type { Sample } from "./api"
import { Loading } from "./AnalysisWidgets"
import { HexViewer } from "./HexViewer"

export function HexAnalysis() {
  const [search, setSearch] = useSearchParams()
  const catalog = useQuery({ queryKey: ["samples"], queryFn: () => api<Sample[]>("/samples") })
  const samples = catalog.data ?? []
  const requested = search.get("sample") ?? ""
  const selected = /^[a-f0-9]{64}$/.test(requested) ? requested : samples[0]?.sha256 ?? ""
  return <>
    <div className="page-title"><div><h1>Hex Analysis</h1>
      <p className="muted">Inspect file bytes, absolute offsets, and their numeric interpretations.</p>
    </div><Link className="button" to="/upload">Submit sample</Link></div>
    <section className="panel">
      {catalog.isPending && <Loading>Loading samples…</Loading>}
      {catalog.error && <p className="error" role="alert">{catalog.error.message}</p>}
      {(!!samples.length || selected) ? <label className="hex-sample-select">Sample<select value={selected}
        onChange={event => setSearch({ sample: event.target.value }, { replace: true })}>
        {selected && !samples.some(item => item.sha256 === selected) && <option value={selected}>{selected.slice(0, 16)}…</option>}
        {samples.map(item => <option key={item.sha256} value={item.sha256}>{item.name} · {item.sha256.slice(0, 8)}</option>)}
      </select></label> : !catalog.isPending && !catalog.error && <p className="muted">Submit a sample to inspect its bytes.</p>}
      {selected && <HexViewer key={selected} sha256={selected} />}
    </section>
  </>
}
