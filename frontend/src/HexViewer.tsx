import { useEffect, useRef, useState } from "react"
import type { FormEvent, KeyboardEvent } from "react"
import { useQuery } from "@tanstack/react-query"
import { api } from "./api"
import { CopyButton, Loading } from "./AnalysisWidgets"

type HexWindow = { size: number; offset: number; hex: string }
const pageSize = 2048
const columns = Array.from({ length: 16 }, (_, index) => index)
const hexByte = (value: number) => value.toString(16).toUpperCase().padStart(2, "0")
export const hexAddress = (value: number) => value.toString(16).toUpperCase().padStart(8, "0")
const printable = (value: number) => value >= 32 && value <= 126
const ascii = (value: number) => printable(value) ? String.fromCharCode(value) : "·"

function Inspector({ bytes, index, offset, little, setLittle }: {
  bytes: Uint8Array; index: number; offset: number; little: boolean; setLittle: (value: boolean) => void
}) {
  const value = bytes[index]
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const remaining = bytes.length - index
  const rows = value === undefined ? [] : [
    ["Hex", hexByte(value)], ["Binary", value.toString(2).padStart(8, "0")],
    ["ASCII", printable(value) ? String.fromCharCode(value) : "Non-printable"],
    ["Unsigned 8-bit", value], ["Signed 8-bit", view.getInt8(index)],
    ["Unsigned 16-bit", remaining >= 2 ? view.getUint16(index, little) : "—"],
    ["Signed 16-bit", remaining >= 2 ? view.getInt16(index, little) : "—"],
    ["Unsigned 32-bit", remaining >= 4 ? view.getUint32(index, little) : "—"],
    ["Signed 32-bit", remaining >= 4 ? view.getInt32(index, little) : "—"],
    ["Unsigned 64-bit", remaining >= 8 ? view.getBigUint64(index, little).toString() : "—"],
    ["Signed 64-bit", remaining >= 8 ? view.getBigInt64(index, little).toString() : "—"],
    ["Float 32-bit", remaining >= 4 ? view.getFloat32(index, little).toPrecision(8) : "—"],
    ["Float 64-bit", remaining >= 8 ? view.getFloat64(index, little).toPrecision(16) : "—"],
  ]
  return <section className="hex-inspector chart-inset">
    <h3>Data inspector</h3>
    {rows.length ? <>
      <p className="muted">Selected offset <code>0x{hexAddress(offset)}</code></p>
      <div className="tabs" aria-label="Byte order">
        <button className="compact" aria-pressed={little} onClick={() => setLittle(true)}>Little endian</button>
        <button className="compact" aria-pressed={!little} onClick={() => setLittle(false)}>Big endian</button>
      </div>
      <dl>{rows.map(([label, content]) => <div key={label}><dt>{label}</dt><dd><code>{content}</code></dd></div>)}</dl>
    </> : <p className="muted">Select a byte to inspect its value.</p>}
  </section>
}

export function HexViewer({ sha256, jumpTo }: { sha256: string; jumpTo?: { offset: number } }) {
  const [selected, setSelected] = useState(0)
  const [jump, setJump] = useState("")
  const [invalid, setInvalid] = useState(false)
  const [little, setLittle] = useState(true)
  const [size, setSize] = useState<number>()
  const viewport = useRef<HTMLDivElement>(null)
  const reveal = useRef(false)
  const start = Math.floor(selected / pageSize) * pageSize
  const page = useQuery({
    queryKey: ["hex-grid", sha256, start],
    queryFn: ({ signal }) => api<HexWindow>(`/samples/${sha256}/hex?offset=${start}&length=${pageSize + 7}`, { signal }),
    gcTime: 0,
  })
  useEffect(() => { if (page.data) setSize(page.data.size) }, [page.data])
  useEffect(() => {
    if (jumpTo) {
      setSelected(jumpTo.offset)
      setJump(hexAddress(jumpTo.offset))
      setInvalid(false)
      reveal.current = true
    }
  }, [jumpTo])
  useEffect(() => {
    if (!reveal.current || !page.data) return
    const target = viewport.current?.querySelector<HTMLButtonElement>(`[data-offset="${selected}"]`)
    if (target) {
      reveal.current = false
      target.focus({ preventScroll: true })
      target.scrollIntoView({ block: "nearest", inline: "nearest" })
    }
  }, [page.data, selected])

  const total = page.data?.size ?? size
  const values = Uint8Array.from(page.data?.hex.match(/../g) ?? [], pair => Number.parseInt(pair, 16))
  const shown = Math.min(pageSize, values.length)
  const last = total ? Math.floor((total - 1) / pageSize) * pageSize : 0
  const rowCount = Math.ceil(shown / columns.length)

  function goTo(offset: number, focus = false) {
    if (total === undefined || offset < 0 || offset >= total) return
    setSelected(offset)
    setJump(hexAddress(offset))
    setInvalid(false)
    if (focus && offset === selected) {
      viewport.current?.querySelector<HTMLButtonElement>(`[data-offset="${offset}"]`)?.focus()
    } else {
      reveal.current = focus
    }
  }

  function submitOffset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const text = jump.trim()
    const decimal = text.startsWith("#")
    const valid = decimal ? /^#\d+$/.test(text) : /^(?:0x)?[\da-f]+$/i.test(text)
    const offset = valid ? Number.parseInt(decimal ? text.slice(1) : text.replace(/^0x/i, ""), decimal ? 10 : 16) : NaN
    if (total === undefined || !Number.isSafeInteger(offset) || offset >= total) setInvalid(true)
    else goTo(offset, true)
  }

  function navigateByte(event: KeyboardEvent<HTMLButtonElement>, offset: number) {
    const direction: Record<string, number> = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -16, ArrowDown: 16 }
    if (!(event.key in direction)) return
    event.preventDefault()
    goTo(offset + direction[event.key], true)
  }

  return <section className="hex-workspace">
    <div className="hex-toolbar">
      <form className="hex-offset-form" onSubmit={submitOffset}>
        <label>Go to offset<input value={jump} placeholder="00000000" aria-invalid={invalid}
          onChange={event => { setJump(event.target.value); setInvalid(false) }} /></label>
        <button type="submit" disabled={!total}>Go</button>
      </form>
      <div className="focus-actions" aria-label="File pages">
        <button className="secondary compact" disabled={!start} onClick={() => goTo(0)}>First</button>
        <button className="secondary compact" disabled={!start} onClick={() => goTo(start - pageSize)}>Previous</button>
        <button className="secondary compact" disabled={start >= last} onClick={() => goTo(start + pageSize)}>Next</button>
        <button className="secondary compact" disabled={start >= last} onClick={() => goTo(last)}>Last</button>
      </div>
    </div>
    <p className="muted">Offsets are hexadecimal. Prefix decimal offsets with <code>#</code>.</p>
    {invalid && <p className="error" role="alert">Enter an offset within the file.</p>}
    {page.error && <p className="error" role="alert">{page.error.message}</p>}
    {page.isPending && <Loading>Reading bytes…</Loading>}
    {page.data?.size === 0 && <p>This file contains no bytes.</p>}
    {!!shown && page.data && <>
      <div className="hex-status focus-actions">
        <span>Offsets <code>{hexAddress(page.data.offset)}–{hexAddress(page.data.offset + shown - 1)}</code> · {total?.toLocaleString()} bytes total</span>
        <CopyButton key={start} label="Copy page hex" value={Array.from(values.subarray(0, shown), hexByte).join(" ")} />
      </div>
      <div className="hex-analysis-layout">
        <div ref={viewport} className="hex-scroll" role="region" aria-label="File bytes by offset" tabIndex={0}>
          <table className="hex-grid">
            <thead><tr><th scope="col">Offset</th>
              {columns.map(column => <th key={column} scope="col">{hexByte(column)}</th>)}
              <th scope="col">ASCII</th>
            </tr></thead>
            <tbody>{Array.from({ length: rowCount }, (_, row) => {
              const rowIndex = row * columns.length
              const rowOffset = start + rowIndex
              return <tr key={rowOffset}><th scope="row">{hexAddress(rowOffset)}</th>
                {columns.map(column => {
                  const index = rowIndex + column
                  if (index >= shown) return <td key={column} />
                  const value = values[index]
                  const offset = rowOffset + column
                  return <td key={column}><button type="button" data-offset={offset}
                    className={`hex-byte ${value === 0 ? "hex-zero" : printable(value) ? "hex-printable" : ""}`}
                    aria-label={`Offset ${hexAddress(offset)}, byte ${hexByte(value)}`}
                    aria-pressed={selected === offset} tabIndex={selected === offset ? 0 : -1}
                    onClick={() => goTo(offset)} onKeyDown={event => navigateByte(event, offset)}>{hexByte(value)}</button></td>
                })}
                <td className="hex-ascii">{Array.from(values.subarray(rowIndex, Math.min(shown, rowIndex + 16)), (value, column) =>
                  <span key={column} className={selected === rowOffset + column ? "hex-ascii-selected" : ""}>{ascii(value)}</span>)}</td>
              </tr>
            })}</tbody>
          </table>
        </div>
        <Inspector bytes={values} index={selected - start} offset={selected} little={little} setLittle={setLittle} />
      </div>
    </>}
  </section>
}
