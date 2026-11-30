import { useCallback, useEffect, useState } from 'react'
import { getStatus } from '../api/client'
import type { StatusResponse } from '../types'

function CheckIcon() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 14 14"
      fill="none"
      aria-hidden="true"
    >
      <circle cx="7" cy="7" r="7" fill="#27ae60" />
      <path
        d="M3.5 7l2.5 2.5 4.5-4.5"
        stroke="#fff"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}

function CrossIcon() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 14 14"
      fill="none"
      aria-hidden="true"
    >
      <circle cx="7" cy="7" r="7" fill="#c0392b" />
      <path
        d="M4.5 4.5l5 5M9.5 4.5l-5 5"
        stroke="#fff"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  )
}

interface StatusRowProps {
  label: string
  value: string
  ok: boolean
}

function StatusRow({ label, value, ok }: StatusRowProps) {
  return (
    <div className="status-row">
      <div className="status-row-left">
        {ok ? <CheckIcon /> : <CrossIcon />}
        <span className="status-label">{label}</span>
      </div>
      <span className={ok ? 'status-ok' : 'status-error'}>{value}</span>
    </div>
  )
}

export default function StatusPage() {
  const [data, setData] = useState<StatusResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const check = useCallback((signal?: AbortSignal) => {
    setLoading(true)
    setError(null)
    getStatus(signal)
      .then(setData)
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === 'AbortError') return
        setData(null)
        setError('Could not reach the backend')
      })
      .finally(() => {
        if (!signal?.aborted) setLoading(false)
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    check(controller.signal)
    return () => controller.abort()
  }, [check])

  const allGood = data && data.db === 'connected' && data.seeded

  return (
    <div className="page-content">
      <div className="status-header">
        <h1>Environment Setup</h1>
        <p className="status-subtitle">
          Checks that the database is reachable and seeded correctly.
        </p>
      </div>

      {loading && <p className="muted">Checking setup…</p>}
      {error && <p className="error">{error}</p>}

      {data && (
        <div className="status-card">
          <div className="status-rows">
            <StatusRow
              label="Database"
              value={data.db}
              ok={data.db === 'connected'}
            />
            <StatusRow
              label="Records seeded"
              value={`${data.record_count} / ${data.expected_count}`}
              ok={data.seeded}
            />
          </div>

          <div
            className={`status-banner ${allGood ? 'status-banner-ok' : 'status-banner-error'}`}
          >
            {allGood
              ? 'Setup completed successfully!'
              : 'Setup incomplete. Run the seed script as specified in the README and refresh this page.'}
          </div>
        </div>
      )}

      <button
        type="button"
        className="recheck-button"
        onClick={() => check()}
        disabled={loading}
      >
        {loading ? 'Checking…' : 'Re-check'}
      </button>
    </div>
  )
}
