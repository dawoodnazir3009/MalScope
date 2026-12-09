import type { Analysis, Sample } from "./api"

type Bar = { label: string; value: number; display?: string; warning?: boolean }

export function WarningIcon() {
  return <span className="warning-icon" aria-hidden="true">⚠</span>
}

export function BarChart({ items, maximum }: { items: Bar[]; maximum?: number }) {
  const scale = maximum ?? Math.max(1, ...items.map(item => item.value))
  return <ul className="chart-bars">
    {items.map((item, index) => <li key={index} className={item.warning ? "chart-warning" : undefined}>
      <span>{item.label}</span><div className="chart-track" aria-hidden="true">
        <div style={{ width: `${Math.max(0, Math.min(100, 100 * item.value / scale))}%` }} />
      </div><strong>{item.display ?? item.value.toLocaleString()}</strong>
    </li>)}
  </ul>
}

export function CatalogCharts({ samples }: { samples: Sample[] }) {
  const types = new Map<string, number>()
  for (const sample of samples) types.set(sample.kind, (types.get(sample.kind) ?? 0) + 1)
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date()
    date.setHours(0, 0, 0, 0)
    date.setDate(date.getDate() - (6 - index))
    return { date, count: 0 }
  })
  const newest = new Date(days[6].date)
  newest.setDate(newest.getDate() + 1)
  for (const sample of samples) {
    const date = new Date(sample.first_seen)
    if (date < newest) {
      const bucket = days.find((day, index) => date >= day.date && date < (days[index + 1]?.date ?? newest))
      if (bucket) bucket.count += 1
    }
  }
  const maximum = Math.max(1, ...days.map(day => day.count))
  return <div className="chart-grid">
    <section className="panel chart-card">
      <h2>Sample intake</h2>
      <p className="muted chart-caption">First seen over the last 7 days · recent catalog only</p>
      <ul className="intake-chart">
        {days.map(({ date, count }) => <li key={date.getTime()}>
          <div className="intake-track" aria-hidden="true"><div style={{ height: `${100 * count / maximum}%` }} /></div>
          <span>{date.toLocaleDateString(undefined, { weekday: "short" })}</span>
          <strong>{count}</strong>
        </li>)}
      </ul>
    </section>
    <section className="panel chart-card">
      <h2>Sample types</h2>
      <p className="muted chart-caption">Distribution across {samples.length.toLocaleString()} recent samples</p>
      <BarChart maximum={samples.length} items={[...types.entries()].sort((a, b) => b[1] - a[1])
        .map(([label, value]) => ({ label: label === "pe" ? "Windows PE" : label, value }))} />
    </section>
  </div>
}

export function AnalysisCharts({ data }: { data: Analysis }) {
  const indicators = Object.entries(data.indicators).filter(([, values]) => values.length)
  const sections = data.sections ?? []
  if (!indicators.length && !sections.length) return null
  return <div className="chart-grid analysis-charts">
    {!!indicators.length && <section className="chart-card chart-inset">
      <h2>Extracted indicators</h2>
      <BarChart items={indicators.map(([label, values]) => ({ label: label.replaceAll("_", " "), value: values.length }))} />
    </section>}
    {!!sections.length && <section className="chart-card chart-inset">
      <h2>PE section entropy</h2>
      <p className="muted chart-caption">0–8 bits per byte · highlighted sections warrant review</p>
      <BarChart maximum={8} items={sections.map(section => ({
        label: section.name || "(unnamed)", value: section.entropy,
        display: `${section.entropy}${section.high_entropy ? " · high" : ""}`, warning: section.high_entropy,
      }))} />
    </section>}
  </div>
}

export function ObservationChart({ observations }: { observations: NonNullable<Analysis["observations"]> }) {
  if (!observations.length) return null
  const counts = new Map<string, number>()
  for (const { category } of observations) counts.set(category, (counts.get(category) ?? 0) + 1)
  return <section className="chart-card chart-inset">
    <h2>Recorded activity by category</h2>
    <BarChart items={[...counts.entries()].sort((a, b) => b[1] - a[1])
      .map(([label, value]) => ({ label: label.replaceAll("_", " "), value }))} />
  </section>
}
