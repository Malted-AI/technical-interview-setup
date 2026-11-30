import type { StatusResponse } from '../types'

async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json() as Promise<T>
}

export function getStatus(signal?: AbortSignal) {
  return apiFetch<StatusResponse>('/status', { signal })
}
