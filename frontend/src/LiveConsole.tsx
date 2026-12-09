import { useEffect, useRef, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import type RFB from "@novnc/novnc"
import { api } from "./api"

export function LiveConsole() {
  const viewport = useRef<HTMLDivElement>(null)
  const remote = useRef<RFB | null>(null)
  const attempt = useRef(0)
  const [state, setState] = useState<"idle" | "connecting" | "connected">("idle")
  const [control, setControl] = useState(false)
  const [fit, setFit] = useState(true)
  const [expanded, setExpanded] = useState(false)
  const [credentials, setCredentials] = useState<string[]>([])
  const [notice, setNotice] = useState("")
  const status = useQuery({
    queryKey: ["live-status"],
    queryFn: () => api<{ configured: boolean; authorized: boolean }>("/live/status"),
  })

  function disconnect(close = true) {
    attempt.current += 1
    const connection = remote.current
    remote.current = null
    if (close) connection?.disconnect()
    setCredentials([])
    setState("idle")
    setExpanded(false)
  }

  useEffect(() => () => {
    attempt.current += 1
    remote.current?.disconnect()
    remote.current = null
  }, [])

  useEffect(() => {
    if (!expanded) return
    const close = (event: KeyboardEvent) => { if (event.key === "Escape") setExpanded(false) }
    document.addEventListener("keydown", close)
    return () => document.removeEventListener("keydown", close)
  }, [expanded])

  function resizeView(next: boolean) {
    const viewer = remote.current
    if (!viewer) return
    viewer.scaleViewport = next
    viewer.clipViewport = !next
    viewer.dragViewport = !next
    setFit(next)
  }

  async function connect() {
    const id = ++attempt.current
    setNotice("")
    setControl(false)
    setFit(true)
    setState("connecting")
    try {
      const { default: Viewer } = await import("@novnc/novnc")
      if (attempt.current !== id || !viewport.current) return
      const token = sessionStorage.getItem("malscope-token")
      if (!token) throw new Error("Sign in to start a live session.")
      const url = `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws/live-console`
      const viewer = new Viewer(viewport.current, url, { shared: true, wsProtocols: ["malscope-live", `auth.${token}`] })
      remote.current = viewer
      viewer.scaleViewport = true
      viewer.viewOnly = true
      viewer.addEventListener("connect", () => {
        if (remote.current !== viewer) return
        setState("connected")
        setCredentials([])
      })
      viewer.addEventListener("credentialsrequired", event => {
        if (remote.current !== viewer) return
        setCredentials((event as CustomEvent<{ types: string[] }>).detail.types)
      })
      viewer.addEventListener("securityfailure", () => {
        if (remote.current === viewer) setNotice("The FLARE console rejected its VNC credentials.")
      })
      viewer.addEventListener("disconnect", event => {
        if (remote.current !== viewer) return
        disconnect(false)
        if (!(event as CustomEvent<{ clean: boolean }>).detail.clean) {
          setNotice(previous => previous || "The console disconnected. Check that FLARE is running, VNC is listening locally, and no other Live Lab session is open.")
        }
      })
    } catch (error) {
      if (attempt.current !== id) return
      disconnect()
      setNotice(error instanceof Error ? error.message : "The console did not connect.")
    }
  }

  return <>
    <div className="page-title"><div><h1>Live Lab</h1><p className="muted">View and control the FLARE Windows desktop.</p></div></div>
    <section className={`panel live-panel ${expanded ? "live-panel-expanded" : ""}`}>
      {status.isPending && <p>Checking console configuration…</p>}
      {status.error && <p className="error" role="alert">{status.error.message}</p>}
      {status.data && !status.data.authorized && <p>Sign in as a MalScope administrator to open the console.</p>}
      {status.data?.authorized && !status.data.configured && <p>Set <code>LIVE_VNC_PORT</code> in the PC’s <code>backend/.env</code> and restart the portal to connect a local VNC console.</p>}
      {status.data?.authorized && status.data.configured && <div className="live-toolbar">
        {state === "idle" ? <button onClick={() => void connect()}>Connect to FLARE</button> : <button className="secondary" onClick={() => disconnect()}>Disconnect</button>}
        <button className="secondary" disabled={state !== "connected"} aria-pressed={control} onClick={() => {
          if (!control && !fit) resizeView(true)
          if (remote.current) remote.current.viewOnly = control
          setControl(value => !value)
        }}>{control ? "Disable control" : "Enable control"}</button>
        <button className="secondary" disabled={state !== "connected" || !control} onClick={() => remote.current?.sendCtrlAltDel()}>Ctrl+Alt+Del</button>
        <button className="secondary" disabled={state !== "connected" || control} onClick={() => resizeView(!fit)}>{fit ? "Actual size" : "Fit screen"}</button>
        <button className="secondary" disabled={state !== "connected"} aria-pressed={expanded} onClick={() => setExpanded(value => !value)}>
          {expanded ? "Exit fullscreen" : "Fullscreen"}
        </button>
        <span className="muted" role="status">{state === "connected" ? control ? "Interactive" : "View only" : state === "connecting" ? "Connecting…" : "Disconnected"}</span>
      </div>}
      {state === "connected" && !fit && <p className="muted">Drag inside the viewer to pan the desktop.</p>}
      {notice && <p className="error" role="alert">{notice}</p>}
      {credentials.length > 0 && <form className="inline" onSubmit={event => {
        event.preventDefault()
        const values = Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>
        remote.current?.sendCredentials(values)
        event.currentTarget.reset()
        setCredentials([])
      }}>
        {credentials.map(name => <label key={name}>VNC {name}<input required name={name} type={name === "password" ? "password" : "text"} autoComplete="off" /></label>)}
        <button>Connect</button>
      </form>}
      <div className="live-screen" ref={viewport} hidden={state === "idle"} />
    </section>
  </>
}
