import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { getCurrentAnalyst, getStoredToken, login, logout, getDetections, getIncidents, getIncidentTimeline } from './api'
import type { Analyst, Detection, Incident, IncidentAuditEvent } from './types'
import './App.css'

function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`severity-badge ${severity}`}>{severity}</span>
}

function formatDate(value: string) {
  return new Date(value).toLocaleString()
}

function App() {
  const [analyst, setAnalyst] = useState<Analyst | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const [detections, setDetections] = useState<Detection[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [dataLoading, setDataLoading] = useState(false)
  const [dataError, setDataError] = useState('')
  const [activeView, setActiveView] = useState('overview')
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null)
  const [selectedDetection, setSelectedDetection] = useState<Detection | null>(null)
  const [detectionSearch, setDetectionSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')

  const filteredDetections = detections.filter((detection) => {
    const query = detectionSearch.trim().toLowerCase()

    const matchesSearch = !query || [
      detection.title,
      detection.rule_id,
      detection.source_host,
      detection.source_ip,
      detection.destination_ip,
      detection.username,
    ].some((value) => value?.toLowerCase().includes(query))

    const matchesSeverity =
      severityFilter === 'all' || detection.severity === severityFilter

    return matchesSearch && matchesSeverity
  })
  const [incidentTimeline, setIncidentTimeline] = useState<IncidentAuditEvent[]>([])
  const [timelineLoading, setTimelineLoading] = useState(false)
  const [timelineError, setTimelineError] = useState('')

  const loadDashboard = useCallback(async () => {
    setDataLoading(true)
    setDataError('')

    try {
      const [detectionData, incidentData] = await Promise.all([
        getDetections({ limit: 50 }),
        getIncidents({ limit: 50 }),
      ])
      setDetections(detectionData)
      setIncidents(incidentData)
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Unable to load SIEM data.')
    } finally {
      setDataLoading(false)
    }
  }, [])

  async function handleSelectIncident(incident: Incident) {
    setSelectedIncident(incident)
    setIncidentTimeline([])
    setTimelineError('')
    setTimelineLoading(true)

    try {
      const timeline = await getIncidentTimeline(incident.incident_id)
      setIncidentTimeline(timeline)
    } catch (err) {
      setTimelineError(
        err instanceof Error ? err.message : 'Unable to load incident timeline.',
      )
    } finally {
      setTimelineLoading(false)
    }
  }

  function handleCloseIncident() {
    setSelectedIncident(null)
    setIncidentTimeline([])
    setTimelineError('')
  }

  function handleSelectDetection(detection: Detection) {
    setSelectedDetection(detection)
    setActiveView('detections')
  }

  function handleCloseDetection() {
    setSelectedDetection(null)
  }

  useEffect(() => {
    if (!getStoredToken()) {
      setLoading(false)
      return
    }

    getCurrentAnalyst()
      .then(setAnalyst)
      .catch(() => setAnalyst(null))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    if (analyst) loadDashboard()
  }, [analyst, loadDashboard])

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    setSubmitting(true)

    try {
      const result = await login(username.trim(), password)
      setAnalyst(result.analyst)
      setPassword('')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to sign in.')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleLogout() {
    try {
      await logout()
    } catch {
      // Local session is cleared even if the API is unavailable.
    }
    setAnalyst(null)
    setDetections([])
    setIncidents([])
    setPassword('')
  }

  if (loading) {
    return <main className="loading-screen">PHYLON SENTINEL</main>
  }

  if (!analyst) {
    return (
      <main className="login-page">
        <section className="login-panel">
          <div className="brand-mark">P</div>
          <p className="eyebrow">SECURITY OPERATIONS PLATFORM</p>
          <h1>PHYLON <span>SENTINEL</span></h1>
          <p className="login-subtitle">Centralised visibility. Evidence-led security.</p>
          <div className="login-divider" />
          <h2>Analyst sign in</h2>
          <p className="form-hint">Authenticate with your registered analyst account.</p>

          <form onSubmit={handleLogin}>
            <label htmlFor="username">Username</label>
            <input
              id="username"
              autoComplete="username"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              required
            />
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
            {error && <p className="form-error" role="alert">{error}</p>}
            <button type="submit" disabled={submitting}>
              {submitting ? 'Authenticating...' : 'Sign in securely'}
            </button>
          </form>
          <p className="login-footer">Protected analyst access · PHYLON SENTINEL</p>
        </section>
      </main>
    )
  }

  const criticalCount = detections.filter((item) => item.severity === 'critical').length
  const highCount = detections.filter((item) => item.severity === 'high').length
  const openCount = incidents.filter((item) => item.status === 'open').length
  const investigatingCount = incidents.filter((item) => item.status === 'investigating').length

  return (
    <main className="soc-layout">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <span className="brand-mark small">P</span>
          <div><strong>PHYLON</strong><span>SENTINEL</span></div>
        </div>
        <p className="nav-label">WORKSPACE</p>
        <button className={activeView === 'overview' ? 'nav-item active' : 'nav-item'} onClick={() => setActiveView('overview')}>◫ <span>Overview</span></button>
        <button className={activeView === 'detections' ? 'nav-item active' : 'nav-item'} onClick={() => setActiveView('detections')}>⌁ <span>Detections</span><b>{detections.length}</b></button>
        <button className={activeView === 'incidents' ? 'nav-item active' : 'nav-item'} onClick={() => setActiveView('incidents')}>◎ <span>Incidents</span><b>{incidents.length}</b></button>
        <div className="sidebar-bottom">
          <span className="connection-dot" /> API CONNECTED
        </div>
      </aside>

      <section className="soc-main">
        <header className="topbar">
          <div><span className="topbar-label">SECURITY OPERATIONS CENTRE</span><strong>{activeView.toUpperCase()}</strong></div>
          <div className="topbar-actions">
            <span className="analyst-name">{analyst.username}</span>
            <span className="role-badge">{analyst.role.replace('_', ' ')}</span>
            <button className="logout-button" onClick={handleLogout}>Sign out</button>
          </div>
        </header>
        <div className="content-area">
          <div className="page-heading">
            <div>
              <p className="eyebrow">THREAT MONITORING</p>
              <h1>{activeView === 'overview' ? 'Security overview' : activeView === 'detections' ? 'Security detections' : 'Incident management'}</h1>
              <p className="muted">Live records retrieved from PHYLON SENTINEL.</p>
            </div>
            <button className="refresh-button" onClick={loadDashboard} disabled={dataLoading}>
              {dataLoading ? 'Refreshing...' : '↻ Refresh data'}
            </button>
          </div>

          {dataError && <div className="data-error" role="alert">{dataError}</div>}

          {activeView === 'overview' && (
            <>
              <div className="summary-grid">
                <article className="summary-card">
                  <span>LOADED DETECTIONS</span>
                  <strong>{detections.length}</strong>
                  <small>Latest 50 records</small>
                </article>
                <article className="summary-card">
                  <span>OPEN INCIDENTS</span>
                  <strong>{openCount}</strong>
                  <small>{investigatingCount} investigating</small>
                </article>
                <article className="summary-card critical-card">
                  <span>CRITICAL DETECTIONS</span>
                  <strong>{criticalCount}</strong>
                  <small>Among loaded detections</small>
                </article>
                <article className="summary-card high-card">
                  <span>HIGH DETECTIONS</span>
                  <strong>{highCount}</strong>
                  <small>Among loaded detections</small>
                </article>
              </div>
              <div className="section-heading">
                <h2>Recent detections</h2>
                <button onClick={() => setActiveView('detections')}>View all →</button>
              </div>
            </>
          )}
          {(activeView === 'overview' || (activeView === 'detections' && !selectedDetection)) && (
            <section className="data-panel">
              <div className="table-heading">
                <div><h2>Detection activity</h2><p>Most recent detection records</p></div>
                <span className="record-count">
                  {activeView === 'detections'
                    ? `${filteredDetections.length} of ${detections.length} records`
                    : `${detections.length} loaded`}
                </span>
              </div>

              {activeView === 'detections' && (
                <div className="detection-filters">
                  <input
                    type="search"
                    placeholder="Search title, rule, host, IP or username..."
                    value={detectionSearch}
                    onChange={(event) => setDetectionSearch(event.target.value)}
                    aria-label="Search detections"
                  />

                  <select
                    value={severityFilter}
                    onChange={(event) => setSeverityFilter(event.target.value)}
                    aria-label="Filter detections by severity"
                  >
                    <option value="all">All severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>

                  <button
                    type="button"
                    className="back-button"
                    onClick={() => {
                      setDetectionSearch('')
                      setSeverityFilter('all')
                    }}
                  >
                    Clear filters
                  </button>
                </div>
              )}
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr><th>DETECTION</th><th>RULE</th><th>SEVERITY</th><th>SOURCE HOST</th><th>SOURCE IP</th><th>LAST SEEN</th></tr>
                  </thead>
                  <tbody>
                    {(activeView === 'detections' ? filteredDetections : detections).map((item) => (
                      <tr key={item.detection_id}>
                        <td>
                          <button
                            className="incident-link"
                            onClick={() => handleSelectDetection(item)}
                          >
                            {item.title}
                          </button>
                          <small>{item.detection_id.slice(0, 12)}</small>
                        </td>
                        <td className="mono">{item.rule_id}</td>
                        <td><SeverityBadge severity={item.severity} /></td>
                        <td>{item.source_host || '—'}</td>
                        <td className="mono">{item.source_ip || '—'}</td>
                        <td>{formatDate(item.last_seen)}</td>
                      </tr>
                    ))}
                    {!(activeView === 'detections' ? filteredDetections : detections).length && (
                      <tr>
                        <td colSpan={6} className="empty-state">
                          {dataLoading
                            ? 'Loading detections...'
                            : detections.length
                              ? 'No detections match your search or severity filter.'
                              : 'No detection records found.'}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          )}
          {activeView === 'detections' && selectedDetection && (
            <section className="investigation-view">
              <div className="investigation-header">
                <button className="back-button" onClick={handleCloseDetection}>
                  ← Back to detections
                </button>
                <span className="record-count">DETECTION INVESTIGATION</span>
              </div>

              <section className="data-panel investigation-panel">
                <div className="table-heading">
                  <div>
                    <p className="eyebrow">DETECTION RECORD</p>
                    <h2>{selectedDetection.title}</h2>
                    <p>{selectedDetection.detection_id}</p>
                  </div>
                  <div className="investigation-badges">
                    <SeverityBadge severity={selectedDetection.severity} />
                  </div>
                </div>

                <p className="investigation-description">
                  {selectedDetection.description || 'No description available.'}
                </p>

                <div className="incident-detail-grid">
                  <article className="detail-card">
                    <span>RULE ID</span>
                    <strong>{selectedDetection.rule_id}</strong>
                  </article>
                  <article className="detail-card">
                    <span>SOURCE HOST</span>
                    <strong>{selectedDetection.source_host || '—'}</strong>
                  </article>
                  <article className="detail-card">
                    <span>SOURCE IP</span>
                    <strong>{selectedDetection.source_ip || '—'}</strong>
                  </article>
                  <article className="detail-card">
                    <span>DESTINATION IP</span>
                    <strong>{selectedDetection.destination_ip || '—'}</strong>
                  </article>
                  <article className="detail-card">
                    <span>USERNAME</span>
                    <strong>{selectedDetection.username || '—'}</strong>
                  </article>
                  <article className="detail-card">
                    <span>PROCESS</span>
                    <strong>{selectedDetection.process_name || '—'}</strong>
                  </article>
                  <article className="detail-card">
                    <span>EVENT CATEGORY</span>
                    <strong>{selectedDetection.event_category || '—'}</strong>
                  </article>
                  <article className="detail-card">
                    <span>EVENT ACTION</span>
                    <strong>{selectedDetection.event_action || '—'}</strong>
                  </article>
                  <article className="detail-card">
                    <span>EVENT COUNT</span>
                    <strong>{selectedDetection.event_count}</strong>
                  </article>
                  <article className="detail-card">
                    <span>FIRST SEEN</span>
                    <strong>{formatDate(selectedDetection.first_seen)}</strong>
                  </article>
                  <article className="detail-card">
                    <span>LAST SEEN</span>
                    <strong>{formatDate(selectedDetection.last_seen)}</strong>
                  </article>
                  <article className="detail-card">
                    <span>CREATED AT</span>
                    <strong>{formatDate(selectedDetection.created_at)}</strong>
                  </article>
                </div>

                <div className="investigation-section">
                  <h3>Associated event IDs</h3>
                  {selectedDetection.event_ids.length ? (
                    <div className="id-list">
                      {selectedDetection.event_ids.map((id) => (
                        <code className="id-chip" key={id}>{id}</code>
                      ))}
                    </div>
                  ) : (
                    <p className="timeline-message">No associated event IDs.</p>
                  )}
                </div>

                <div className="investigation-section">
                  <h3>Detection attributes</h3>
                  <pre>{JSON.stringify(selectedDetection.attributes, null, 2)}</pre>
                </div>
              </section>
            </section>
          )}

          {activeView === 'incidents' && (
            selectedIncident ? (
              <section className="investigation-view">
                <div className="investigation-header">
                  <button className="back-button" onClick={handleCloseIncident}>
                    ← Back to incidents
                  </button>
                  <span className="record-count">INCIDENT INVESTIGATION</span>
                </div>

                <section className="data-panel investigation-panel">
                  <div className="table-heading">
                    <div>
                      <p className="eyebrow">INCIDENT RECORD</p>
                      <h2>{selectedIncident.title}</h2>
                      <p>{selectedIncident.incident_id}</p>
                    </div>
                    <div className="investigation-badges">
                      <SeverityBadge severity={selectedIncident.severity} />
                      <span className={`status-badge ${selectedIncident.status}`}>
                        {selectedIncident.status}
                      </span>
                    </div>
                  </div>

                  <div className="incident-detail-grid">
                    <article className="detail-card">
                      <span>SOURCE HOST</span>
                      <strong>{selectedIncident.source_host || '—'}</strong>
                    </article>
                    <article className="detail-card">
                      <span>SOURCE IP</span>
                      <strong className="mono">{selectedIncident.source_ip || '—'}</strong>
                    </article>
                    <article className="detail-card">
                      <span>USERNAME</span>
                      <strong>{selectedIncident.username || '—'}</strong>
                    </article>
                    <article className="detail-card">
                      <span>CORRELATION BASIS</span>
                      <strong>{selectedIncident.correlation_basis}</strong>
                    </article>
                    <article className="detail-card">
                      <span>FIRST SEEN</span>
                      <strong>{formatDate(selectedIncident.first_seen)}</strong>
                    </article>
                    <article className="detail-card">
                      <span>LAST SEEN</span>
                      <strong>{formatDate(selectedIncident.last_seen)}</strong>
                    </article>
                  </div>

                  <div className="investigation-section">
                    <h3>Description</h3>
                    <p>{selectedIncident.description}</p>
                  </div>

                  <div className="investigation-section">
                    <h3>Correlated rule IDs</h3>
                    <div className="id-list">
                      {selectedIncident.rule_ids.map((id) => (
                        <span className="mono id-chip" key={id}>{id}</span>
                      ))}
                    </div>
                  </div>

                  <div className="investigation-section">
                    <h3>Detection IDs ({selectedIncident.detection_ids.length})</h3>
                    <div className="id-list">
                      {selectedIncident.detection_ids.map((id) => (
                        <span className="mono id-chip" key={id}>{id}</span>
                      ))}
                    </div>
                  </div>

                  <div className="investigation-section">
                    <h3>Event IDs ({selectedIncident.event_ids.length})</h3>
                    <div className="id-list">
                      {selectedIncident.event_ids.map((id) => (
                        <span className="mono id-chip" key={id}>{id}</span>
                      ))}
                    </div>
                  </div>
                </section>

                <section className="data-panel timeline-panel">
                  <div className="table-heading">
                    <div>
                      <h2>Incident timeline</h2>
                      <p>Recorded incident activity and audit history</p>
                    </div>
                    <span className="record-count">{incidentTimeline.length} events</span>
                  </div>

                  {timelineLoading && (
                    <p className="timeline-message">Loading incident timeline...</p>
                  )}
                  {timelineError && (
                    <div className="data-error" role="alert">{timelineError}</div>
                  )}
                  {!timelineLoading && !timelineError && !incidentTimeline.length && (
                    <p className="timeline-message">No timeline events recorded for this incident yet.</p>
                  )}

                  {!!incidentTimeline.length && (
                    <div className="timeline-list">
                      {incidentTimeline.map((event) => (
                        <article className="timeline-entry" key={event.id}>
                          <div className="timeline-marker" />
                          <div className="timeline-content">
                            <div className="timeline-event-heading">
                              <strong>{event.event_type.replaceAll('_', ' ')}</strong>
                              <time>{formatDate(event.occurred_at)}</time>
                            </div>
                            <p>
                              Actor: {event.actor_type}
                              {event.actor_id ? ` · ${event.actor_id}` : ''}
                            </p>
                            {Object.keys(event.details).length > 0 && (
                              <pre>{JSON.stringify(event.details, null, 2)}</pre>
                            )}
                          </div>
                        </article>
                      ))}
                    </div>
                  )}
                </section>
              </section>
            ) : (
              <section className="data-panel">
                <div className="table-heading">
                  <div><h2>Security incidents</h2><p>Correlated detection records · Select an incident to investigate</p></div>
                  <span className="record-count">{incidents.length} loaded</span>
                </div>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr><th>INCIDENT</th><th>SEVERITY</th><th>STATUS</th><th>SOURCE HOST</th><th>USERNAME</th><th>FIRST SEEN</th></tr>
                    </thead>
                    <tbody>
                      {incidents.map((item) => (
                        <tr key={item.incident_id}>
                          <td>
                            <button
                              className="incident-link"
                              onClick={() => handleSelectIncident(item)}
                            >
                              {item.title}
                            </button>
                            <small>{item.incident_id.slice(0, 12)}</small>
                          </td>
                          <td><SeverityBadge severity={item.severity} /></td>
                          <td><span className={`status-badge ${item.status}`}>{item.status}</span></td>
                          <td>{item.source_host || '—'}</td>
                          <td>{item.username || '—'}</td>
                          <td>{formatDate(item.first_seen)}</td>
                        </tr>
                      ))}
                      {!incidents.length && <tr><td colSpan={6} className="empty-state">{dataLoading ? 'Loading incidents...' : 'No incident records found.'}</td></tr>}
                    </tbody>
                  </table>
                </div>
              </section>
            )
          )}
        </div>
        <footer className="main-footer">PHYLON SENTINEL <span>·</span> Evidence-led security monitoring</footer>
      </section>
    </main>
  )
}

export default App
