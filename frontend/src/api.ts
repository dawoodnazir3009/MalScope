export interface Sample {
  sha256: string
  sha1: string
  md5: string
  imphash: string | null
  name: string
  size: number
  kind: string
  first_seen: string
  verdict: string
  cached?: boolean
  jobs?: Job[]
}

export interface Job {
  original_filename?: string | null
  stage?: string
  attempts?: number
  lease_expired?: boolean
  events?: JobEvent[]
  id: number
  kind: string
  status: string
  error: string | null
  created: string
  sha256?: string
}

export interface JobEvent {
  stage: string
  timestamp: string
  detail: string | null
}

export interface WorkerHealth {
  enabled: boolean
  online: boolean
  last_seen: string | null
  address: string | null
}

export interface EvidenceCoverage {
  event_count: number
  first_event: string | null
  last_event: string | null
  sources: Record<string, number>
  categories: Record<string, number>
  linked_processes: number
  recording_scope?: {
    channel: string
    window_start: string
    window_end: string
    requested_event_ids: number[]
  } | null
}

export interface Observation {
  category: string
  timestamp: string
  target: string
  detail: string
  source?: string
  process_guid?: string | null
  parent_process_guid?: string | null
  process_id?: number | null
  event_id?: number | null
  initiated?: boolean | null
}

export interface NetworkCandidate {
  kind: "ipv4-addr" | "ipv6-addr" | "domain-name"
  value: string
  evidence: number[]
  score: number
  reputation_flagged: boolean
  periodicity: { process_guid: string; endpoint: string; interval_seconds: number; jitter_percent: number; evidence: number[] } | null
}

export interface BehaviorSignals {
  destinations: { ip: string; evidence: number[] }[]
  startup: { evidence: number; target: string; kind: string }[]
}

export interface IPReputation {
  ip: string
  evidence: number[]
  checked_at: number
  last_analysis_date?: number | null
  potential_malware: boolean
  blocklist_engines?: string[]
  stats: Record<"malicious" | "suspicious" | "harmless" | "undetected", number>
}

export interface EvidenceBrief {
  summary: string
  findings: { text: string; evidence: number[] }[]
  limitations: string[]
  source: "local_model" | "rules"
  model: string | null
  generated_at: string
}

export interface Analysis {
  pe?: Record<string, string | number | boolean>
  sections: { name: string; rva: number; raw_size: number; virtual_size: number; entropy: number; flags: string; high_entropy: boolean }[]
  imports: { dll: string; function: string; address: number; category: string | null; description?: string; review: boolean }[]
  exports: { name: string; rva: number; ordinal: number }[]
  strings: Record<string, { value: string; offset: number }[]>
  indicators: Record<string, string[]>
  resources?: { type: string; name: string; language: number; size: number; entropy: number }[]
  yara?: { rule: string; filename?: string; tags: string[]; description: string; family?: string }[]
  observations?: Observation[]
  ip_reputation?: Record<string, IPReputation>
  observation_note?: string | null
}

export interface Intel {
  links: { virustotal: string; anyrun: string }
  virustotal: {
    malicious: number; total: number; stats?: Record<string, number>; last_analysis_date?: number | null
    tags: string[]; detecting_engines: string[]; family_candidates?: { name: string; engines: number }[]
  } | null
  configured?: boolean
  can_publish_yara?: boolean
  lookup_status?: "cached" | "fresh" | "unconfigured" | "rejected" | "denied" | "not_found" | "rate_limited" | "unavailable"
  fetched_at?: string
  notice?: string
}

export interface Instruction {
  rva: number
  bytes: string
  mnemonic: string
  operands: string
  api: string | null
}

async function apiResponse(path: string, options?: RequestInit): Promise<Response> {
  const token = sessionStorage.getItem("malscope-token")
  const headers = new Headers(options?.headers)
  if (token) headers.set("Authorization", `Bearer ${token}`)
  const response = await fetch(`/api${path}`, { ...options, headers }).catch(() => {
    throw new Error("Cannot reach the MalScope server. Start it and retry.")
  })
  if (!response.ok) {
    if (response.status === 401 && token) {
      sessionStorage.removeItem("malscope-token")
      window.dispatchEvent(new Event("malscope-session-ended"))
    }
    const data = await response.json().catch(() => ({}))
    const fallback = response.status >= 500 ? "The MalScope server is unavailable. Check the server logs and retry." : `Request failed (${response.status})`
    throw new Error(typeof data.detail === "string" ? data.detail : fallback)
  }
  return response
}

export async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await apiResponse(path, options)
  return response.status === 204 ? undefined as T : response.json()
}

export async function apiBlob(path: string): Promise<Blob> {
  return (await apiResponse(path)).blob()
}
