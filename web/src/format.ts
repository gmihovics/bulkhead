/** "3h 4m", "12s": a duration for uptime and ages. */
export function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

export function ago(iso: string, now = Date.now()): string {
  return `${duration(now - new Date(iso).getTime())} ago`;
}

export function dateTime(iso: string): string {
  return new Date(iso).toLocaleString();
}

/** A sandbox egress policy in a few words. */
export function policySummary(p: { allowAll?: boolean; allow?: string[]; allowPrivate?: boolean }): string {
  const parts = [p.allowAll ? 'any public host' : `${p.allow?.length ?? 0} hosts`];
  if (p.allowPrivate) parts.push('private networks');
  return parts.join(' + ');
}
