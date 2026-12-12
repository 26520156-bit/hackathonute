/** Bộ đếm Prometheus tối giản. Chỉ có nhãn cố định, không bao giờ có nội dung người dùng. */
class Metrics {
  private readonly counters = new Map<string, number>();
  private readonly summaries = new Map<string, { sum: number; count: number }>();
  private readonly startedAt = Date.now();

  count(name: string, labels: Record<string, string> = {}, by = 1): void {
    const pairs = Object.entries(labels).map(([k, v]) => `${k}="${v.replace(/[^\w.-]/g, "_")}"`);
    const key = pairs.length ? `assistant_${name}{${pairs.join(",")}}` : `assistant_${name}`;
    this.counters.set(key, (this.counters.get(key) ?? 0) + by);
  }

  observe(name: string, value: number): void {
    const entry = this.summaries.get(name) ?? { sum: 0, count: 0 };
    entry.sum += value;
    entry.count += 1;
    this.summaries.set(name, entry);
  }

  render(gauges: Record<string, number>): string {
    const families = new Map<string, string[]>();
    for (const [key, value] of [...this.counters].sort(([a], [b]) => a.localeCompare(b))) {
      const family = key.split("{")[0] as string;
      families.set(family, [...(families.get(family) ?? []), `${key} ${value}`]);
    }
    const lines = [...families].flatMap(([family, rows]) => [`# TYPE ${family} counter`, ...rows]);
    for (const [name, s] of this.summaries) {
      lines.push(`# TYPE assistant_${name} summary`, `assistant_${name}_sum ${s.sum}`, `assistant_${name}_count ${s.count}`);
    }
    for (const [name, value] of Object.entries({ ...gauges, uptime_seconds: Math.round((Date.now() - this.startedAt) / 1000) })) {
      lines.push(`# TYPE assistant_${name} gauge`, `assistant_${name} ${value}`);
    }
    return `${lines.join("\n")}\n`;
  }
}

export const metrics = new Metrics();
