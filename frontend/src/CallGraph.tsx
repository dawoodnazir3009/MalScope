import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { api } from "./api"
import type { Instruction } from "./api"

type Node = { id: string; name: string; rva: number | null }
type Edge = { source: string; target: string; site: number }
type Graph = { nodes: Node[]; edges: Edge[]; truncated: boolean }
const hex = (address: number) => `0x${address.toString(16)}`
const ROW_HEIGHT = 67

type FunctionNote = {
  model: string
  summary: string
  outline: string[]
  evidence_rvas: string[]
  uncertainties: string[]
}

function AssemblyNote({ sha256, address }: { sha256: string; address: number }) {
  const cache = useQueryClient()
  const endpoint = `/samples/${sha256}/functions/${hex(address)}/note`
  const key = ["assembly-note", sha256, address]
  const query = useQuery({ queryKey: key, queryFn: () => api<FunctionNote | null>(endpoint) })
  const generate = useMutation({
    mutationFn: () => api<FunctionNote>(endpoint, { method: "POST" }),
    onSuccess: note => cache.setQueryData(key, note),
  })
  const note = query.data
  return <section className="evidence-summary">
    <div className="page-title"><h2>C-like analysis · {hex(address)}</h2>
      <button className="secondary" disabled={generate.isPending} onClick={() => generate.mutate()}>
        {generate.isPending ? "Analyzing function…" : "Analyze assembly"}
      </button>
    </div>
    {(generate.error || query.error) && <p className="error" role="alert">{(generate.error || query.error)?.message}</p>}
    {note && <>
      <p className="muted">Local model · {note.model}</p>
      <p>{note.summary}</p>
      <pre className="assembly-outline"><code>{note.outline.join("\n")}</code></pre>
      <p><span className="muted">Evidence RVAs</span> {note.evidence_rvas.map(rva => <code key={rva} className="assembly-reference">{rva}</code>)}</p>
      {note.uncertainties.length > 0 && <details><summary>Uncertainties</summary>
        <ul className="evidence-findings">{note.uncertainties.map((item, index) => <li key={index}>{item}</li>)}</ul>
      </details>}
    </>}
  </section>
}

export function CallGraph({ sha256, pe }: { sha256: string; pe: boolean }) {
  const [root, setRoot] = useState("")
  const [selection, setSelection] = useState<string>()
  const download = useMutation({
    mutationFn: () => api<{ filename: string; listing: string }>(`/samples/${sha256}/assembly-notes`),
    onSuccess: ({ filename, listing }) => {
      const url = URL.createObjectURL(new Blob([listing], { type: "text/plain;charset=utf-8" }))
      const link = document.createElement("a")
      link.href = url
      link.download = filename
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    },
  })
  const query = useQuery({
    queryKey: ["call-graph", sha256, root], enabled: pe,
    queryFn: () => api<Graph>(`/samples/${sha256}/call-graph?root=${encodeURIComponent(root)}`),
  })
  const graph = query.data
  const selected = graph?.nodes.find(node => node.id === selection) ?? graph?.nodes[0]
  const address = selected?.rva
  const assembly = useQuery({
    queryKey: ["graph-assembly", sha256, address], enabled: address != null,
    queryFn: () => api<Instruction[]>(`/samples/${sha256}/disasm?addr=${address?.toString(16)}&n=80`),
  })
  if (!pe) return <p>The call graph requires an x86 or x64 PE sample.</p>

  const incoming = graph?.edges.filter(edge => edge.target === selected?.id && edge.source !== selected.id) ?? []
  const outgoing = graph?.edges.filter(edge => edge.source === selected?.id && edge.target !== selected.id) ?? []
  const selfCalls = graph?.edges.filter(edge => edge.source === selected?.id && edge.target === selected.id) ?? []
  const byId = new Map(graph?.nodes.map(node => [node.id, node]))
  const callerIds = Array.from(new Set(incoming.map(edge => edge.source)))
  const calleeIds = Array.from(new Set(outgoing.map(edge => edge.target)))
  const callers = callerIds.slice(0, 12).flatMap(id => byId.get(id) ?? [])
  const callees = calleeIds.slice(0, 12).flatMap(id => byId.get(id) ?? [])
  const height = Math.max(callers.length, callees.length, 2) * ROW_HEIGHT + 12
  const middle = height / 2
  const centerY = (index: number, count: number) => middle + (index - (count - 1) / 2) * ROW_HEIGHT

  function nodeButton(node: Node, column: number, y: number) {
    return <button key={`${column}-${node.id}`} className="graph-node" aria-pressed={node.id === selected?.id}
      style={{ left: `${column}%`, top: y }} onClick={() => setSelection(node.id)} title={node.name}>
      <span>{node.name}</span><code>{node.rva === null ? "Import" : hex(node.rva)}</code>
    </button>
  }

  return <>
    <div className="page-title"><h2>Function calls</h2>
      <button className="secondary" disabled={download.isPending} onClick={() => download.mutate()}>
        {download.isPending ? "Preparing listing…" : "Download combined listing"}
      </button>
    </div>
    <p className="muted">Inferred from file-backed assembly. Dynamic call targets may be absent.</p>
    {download.error && <p role="alert" className="error">{download.error.message}</p>}
    <form className="inline" onSubmit={event => {
      event.preventDefault()
      setRoot(String(new FormData(event.currentTarget).get("root") ?? "").trim())
      setSelection(undefined)
    }}>
      <label>Start at hex RVA<input name="root" placeholder="Entry point and exports" /></label>
      <button className="secondary">Trace calls</button>
      {graph && <label>Function<select value={selected?.id ?? ""} onChange={event => setSelection(event.target.value)}>
        {graph.nodes.map(node => <option key={node.id} value={node.id}>{node.rva == null ? node.name : `${hex(node.rva)} · ${node.name}`}</option>)}
      </select></label>}
    </form>
    {query.isPending && <p>Tracing calls…</p>}
    {query.error && <p role="alert" className="error">{query.error.message}</p>}
    {graph?.truncated && <p className="muted">The scan reached its size limit. Trace from a specific RVA to explore another branch.</p>}
    {graph && !selected && <p className="muted">No executable entry point or exports were found. Try a known code RVA.</p>}
    {selected && <>
      <div className="graph-scroll">
        <div className="graph-labels"><span>Callers</span><span>Selected function</span><span>Callees</span></div>
        <div className="graph-stage" style={{ height }}>
          <svg viewBox={`0 0 900 ${height}`} preserveAspectRatio="none" aria-hidden="true">
            <defs><marker id="call-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="#6ebdae" /></marker></defs>
            {callers.map((node, index) => <path key={node.id} d={`M 246 ${centerY(index, callers.length)} C 302 ${centerY(index, callers.length)}, 302 ${middle}, 357 ${middle}`} />)}
            {callees.map((node, index) => <path key={node.id} d={`M 543 ${middle} C 598 ${middle}, 598 ${centerY(index, callees.length)}, 654 ${centerY(index, callees.length)}`} />)}
          </svg>
          {callers.map((node, index) => nodeButton(node, 17, centerY(index, callers.length)))}
          {nodeButton(selected, 50, middle)}
          {callees.map((node, index) => nodeButton(node, 83, centerY(index, callees.length)))}
        </div>
      </div>
      <p className="muted">{callerIds.length} caller(s) · {calleeIds.length} callee(s)
        {selfCalls.length ? ` · ${selfCalls.length} recursive call site(s)` : ""}
        {callerIds.length > 12 || calleeIds.length > 12 ? " · Select a function from the list to explore beyond the graph view." : ""}</p>
      {address != null && <>
        <h2>Assembly · {hex(address)}</h2>
        {assembly.isPending && <p>Decoding instructions…</p>}
        {assembly.error && <p role="alert" className="error">{assembly.error.message}</p>}
        {assembly.data && <div className="table-wrap"><table><thead><tr><th>RVA</th><th>Bytes</th><th>Instruction</th><th>Import</th></tr></thead>
          <tbody>{assembly.data.map(item => <tr key={item.rva}><td><code>{hex(item.rva)}</code></td>
            <td><code>{item.bytes}</code></td><td><code><span className="accent">{item.mnemonic}</span> {item.operands}</code></td><td><code>{item.api}</code></td></tr>)}</tbody>
        </table></div>}
        <AssemblyNote key={address} sha256={sha256} address={address} />
      </>}
    </>}
  </>
}
