import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { api } from "./api"
import { Loading } from "./AnalysisWidgets"
import { HexViewer } from "./HexViewer"

type EntropyBlock = { offset: number; length: number; entropy: number }
export type EntropyMap = {
  size: number; block_size: number; blocks: EntropyBlock[]; file_entropy: number | null
  packing: { label: string; reason: string }
  plot_png?: string | null
  plot_error?: string
}
const address = (offset: number) => `0x${offset.toString(16).toUpperCase().padStart(8, "0")}`

export function useFileEntropy(sha256: string, plot = false) {
  return useQuery({
    queryKey: ["binary-entropy", sha256, plot],
    queryFn: ({ signal }) => api<EntropyMap>(`/samples/${sha256}/entropy${plot ? "?plot=true" : ""}`, { signal }),
    enabled: !!sha256,
  })
}

export function EntropyHeatmap({ data, onSelect }: { data: EntropyMap; onSelect?: (offset: number) => void }) {
  const [selectedBlock, setSelectedBlock] = useState<number>()
  const selected = data.blocks.find(block => block.offset === selectedBlock)
  if (!data.blocks.length) return <p className="muted">This file contains no bytes.</p>
  return <>
    <div className="entropy-grid" aria-label="Entropy by file offset">
      {data.blocks.map(block => <button key={block.offset} type="button" className="entropy-block"
        style={{ backgroundColor: `hsl(${205 + block.entropy * 16} 64% ${28 + block.entropy * 4}%)` }}
        title={`${address(block.offset)} · ${block.entropy.toFixed(3)} bits per byte`}
        aria-label={`Offset ${address(block.offset)}, ${block.entropy.toFixed(3)} bits per byte`}
        aria-pressed={block.offset === selectedBlock}
        onClick={() => { setSelectedBlock(block.offset); onSelect?.(block.offset) }} />)}
    </div>
    <div className="entropy-key"><span>0 · Low</span><span className="entropy-gradient" aria-hidden="true" /><span>8 · High</span></div>
    <p className="muted">{data.blocks.length} blocks · up to {data.block_size.toLocaleString()} bytes per block</p>
    {selected && <p role="status">{address(selected.offset)}–{address(selected.offset + selected.length - 1)} · {selected.entropy.toFixed(3)} bits per byte</p>}
  </>
}

export function BinaryViewer({ sha256 }: { sha256: string }) {
  const [target, setTarget] = useState<{ offset: number }>()
  const map = useFileEntropy(sha256)
  return <>
    <details className="chart-inset">
      <summary>File entropy heatmap</summary>
      <p className="muted">Select a block to inspect its starting bytes below.</p>
      {map.error && <p className="error" role="alert">{map.error.message}</p>}
      {map.isPending && <Loading>Calculating file entropy…</Loading>}
      {map.data && <EntropyHeatmap data={map.data} onSelect={offset => setTarget({ offset })} />}
    </details>
    <HexViewer sha256={sha256} jumpTo={target} />
  </>
}
