import { useCallback, useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { getCurrentAnalyst, getStoredToken, login, logout, getDetections, getDetectionDetail, getIncidents, getIncidentStatistics, getIncidentDetail, getEvents, getEventCount, getEventDetail, getEventSourceTypes, exportEvents, getHealth, getDetectionRules, updateDetectionRule, getConnectors, getConnectorRuntime, createConnector, updateConnector, getIncidentAIAnalyses, requestIncidentAIAnalysis } from './api'
import type { Analyst, Detection, DetectionDetail, Incident, IncidentDetail, IncidentStatistics, EventRecord, EventRecordDetail, DetectionRule, Connector, ConnectorRuntime, AIAnalysisRecord } from './types'
import './App.css'

function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`severity-badge ${severity}`}>{severity}</span>
}

function formatDate(value: string) {
  return new Date(value).toLocaleString()
}

function eventField(event: EventRecord, ...keys: string[]): string {
  for (const key of keys) {
    const value = event.normalized_payload[key]
    if (typeof value === 'string' || typeof value === 'number') {
      return String(value)
    }
  }
  return '—'
}

const EVENT_PAGE_SIZE = 50

function App() {
  const [analyst, setAnalyst] = useState<Analyst | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const [detections, setDetections] = useState<Detection[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [incidentStatistics, setIncidentStatistics] = useState<IncidentStatistics | null>(null)
  const [events, setEvents] = useState<EventRecord[]>([])
  const [selectedEvent, setSelectedEvent] = useState<EventRecordDetail | null>(null)
  const [eventDetailLoading, setEventDetailLoading] = useState(false)
  const eventRequestId = useRef(0)
  const [eventError, setEventError] = useState('')
  const [eventSearch, setEventSearch] = useState('')
  const [eventSourceTypes, setEventSourceTypes] = useState<string[]>([])
  const [eventSourceFilter, setEventSourceFilter] = useState('all')
  const [eventSeverityFilter, setEventSeverityFilter] = useState('all')
  const [eventPage, setEventPage] = useState(0)
  const [eventHasMore, setEventHasMore] = useState(false)
  const [eventTotalCount, setEventTotalCount] = useState(0)
  const [eventListLoading, setEventListLoading] = useState(false)
  const [eventListError, setEventListError] = useState('')
  const [eventExporting, setEventExporting] = useState(false)
  const [eventExportError, setEventExportError] = useState('')
  const [dataLoading, setDataLoading] = useState(false)
  const [dataError, setDataError] = useState('')
  const [systemHealth, setSystemHealth] = useState<'checking' | 'healthy' | 'unavailable'>('checking')
  const [healthLastChecked, setHealthLastChecked] = useState<Date | null>(null)
  const [activeView, setActiveView] = useState('overview')
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null)
  const [selectedIncidentDetail, setSelectedIncidentDetail] = useState<IncidentDetail | null>(null)
  const [incidentDetailLoading, setIncidentDetailLoading] = useState(false)
  const [incidentDetailError, setIncidentDetailError] = useState('')
  const incidentRequestId = useRef(0)
  const [aiAnalyses, setAiAnalyses] = useState<AIAnalysisRecord[]>([])
  const [aiAnalysisLoading, setAiAnalysisLoading] = useState(false)
  const [aiAnalysisRequesting, setAiAnalysisRequesting] = useState(false)
  const [aiAnalysisError, setAiAnalysisError] = useState('')
  const aiAnalysisRequestId = useRef(0)
  const [selectedDetection, setSelectedDetection] = useState<DetectionDetail | null>(null)
  const [detectionDetailLoading, setDetectionDetailLoading] = useState(false)
  const [detectionDetailError, setDetectionDetailError] = useState('')
  const detectionRequestId = useRef(0)
  const [detectionSearch, setDetectionSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([])
  const [ruleLoading, setRuleLoading] = useState(false)
  const [ruleError, setRuleError] = useState('')
  const [ruleUpdating, setRuleUpdating] = useState<string | null>(null)
  const [ruleParameterDrafts, setRuleParameterDrafts] = useState<
    Record<string, { threshold: string; windowSeconds: string }>
  >({})
  const [connectors, setConnectors] = useState<Connector[]>([])
  const [connectorRuntime, setConnectorRuntime] = useState<Record<string, ConnectorRuntime>>({})
  const [connectorLoading, setConnectorLoading] = useState(false)
  const [connectorError, setConnectorError] = useState('')
  const [connectorAction, setConnectorAction] = useState<string | null>(null)
  const [connectorFormOpen, setConnectorFormOpen] = useState(false)
  const [connectorEditingId, setConnectorEditingId] = useState<string | null>(null)
  const [connectorName, setConnectorName] = useState('')
  const [connectorPath, setConnectorPath] = useState('')
  const [connectorManagerName, setConnectorManagerName] = useState('')
  const [connectorEnabled, setConnectorEnabled] = useState(false)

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

  const relatedIncident = selectedDetection
    ? incidents.find((incident) =>
        incident.detection_ids.includes(selectedDetection.detection_id),
      ) ?? null
    : null

  const loadDashboard = useCallback(async () => {
    setDataLoading(true)
    setDataError('')

    try {
      const [detectionData, incidentData, statisticsData] = await Promise.all([
        getDetections({ limit: 50 }),
        getIncidents({ limit: 50 }),
        getIncidentStatistics(),
      ])
      setDetections(detectionData)
      setIncidents(incidentData)
      setIncidentStatistics(statisticsData)
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Unable to load SIEM data.')
    } finally {
      setDataLoading(false)
    }
  }, [])

  const loadConnectors = useCallback(async () => {
    setConnectorLoading(true)
    setConnectorError('')

    try {
      const records = await getConnectors({ limit: 200 })
      setConnectors(records)

      const runtimeResults = await Promise.allSettled(
        records.map((connector) => getConnectorRuntime(connector.connector_id)),
      )

      const runtimeMap: Record<string, ConnectorRuntime> = {}

      runtimeResults.forEach((result, index) => {
        if (result.status === 'fulfilled') {
          runtimeMap[records[index].connector_id] = result.value
        }
      })

      setConnectorRuntime(runtimeMap)
    } catch (err) {
      setConnectorError(
        err instanceof Error ? err.message : 'Unable to load connectors.',
      )
    } finally {
      setConnectorLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!analyst || activeView !== 'connectors') return

    loadConnectors()
    const timer = window.setInterval(loadConnectors, 15000)

    return () => window.clearInterval(timer)
  }, [analyst, activeView, loadConnectors])

  async function loadIncidentAIAnalyses(incidentId: string) {
    const requestId = ++aiAnalysisRequestId.current
    setAiAnalysisLoading(true)
    setAiAnalysisError('')

    try {
      const records = await getIncidentAIAnalyses(incidentId)
      if (requestId === aiAnalysisRequestId.current) {
        setAiAnalyses(records)
      }
    } catch (err) {
      if (requestId === aiAnalysisRequestId.current) {
        setAiAnalysisError(
          err instanceof Error ? err.message : 'Unable to load AI analysis history.',
        )
      }
    } finally {
      if (requestId === aiAnalysisRequestId.current) {
        setAiAnalysisLoading(false)
      }
    }
  }

  async function handleRequestAIAnalysis() {
    if (!selectedIncident || !analyst || !['admin', 'analyst'].includes(analyst.role)) {
      return
    }

    const incidentId = selectedIncident.incident_id
    const selectionRequestId = incidentRequestId.current

    setAiAnalysisRequesting(true)
    setAiAnalysisError('')

    try {
      await requestIncidentAIAnalysis(incidentId)

      if (selectionRequestId === incidentRequestId.current) {
        await loadIncidentAIAnalyses(incidentId)
      }
    } catch (err) {
      if (selectionRequestId === incidentRequestId.current) {
        setAiAnalysisError(
          err instanceof Error ? err.message : 'Unable to request AI analysis.',
        )
      }
    } finally {
      if (selectionRequestId === incidentRequestId.current) {
        setAiAnalysisRequesting(false)
      }
    }
  }

  async function handleSelectIncident(incident: Incident) {
    setActiveView('incidents')
    const requestId = ++incidentRequestId.current
    setSelectedIncident(incident)
    setSelectedIncidentDetail(null)
    setAiAnalyses([])
    setAiAnalysisRequesting(false)
    setAiAnalysisError('')
    void loadIncidentAIAnalyses(incident.incident_id)
    setIncidentDetailError('')
    setIncidentDetailLoading(true)

    try {
      const detail = await getIncidentDetail(incident.incident_id)
      if (requestId === incidentRequestId.current) {
        setSelectedIncidentDetail(detail)
      }
    } catch (err) {
      if (requestId === incidentRequestId.current) {
        setIncidentDetailError(
          err instanceof Error ? err.message : 'Unable to load incident investigation.',
        )
      }
    } finally {
      if (requestId === incidentRequestId.current) {
        setIncidentDetailLoading(false)
      }
    }
  }

  function handleCloseIncident() {
    incidentRequestId.current += 1
    aiAnalysisRequestId.current += 1
    setAiAnalyses([])
    setAiAnalysisLoading(false)
    setAiAnalysisRequesting(false)
    setAiAnalysisError('')
    setSelectedIncident(null)
    setSelectedIncidentDetail(null)
    setIncidentDetailLoading(false)
    setIncidentDetailError('')
  }

  async function handleSelectDetection(detection: Detection) {
    const requestId = ++detectionRequestId.current
    setSelectedDetection(null)
    setDetectionDetailError('')
    setDetectionDetailLoading(true)
    setActiveView('detections')

    try {
      const detail = await getDetectionDetail(detection.detection_id)
      if (requestId === detectionRequestId.current) {
        setSelectedDetection(detail)
      }
    } catch (err) {
      if (requestId === detectionRequestId.current) {
        setDetectionDetailError(
          err instanceof Error ? err.message : 'Unable to load detection evidence.',
        )
      }
    } finally {
      if (requestId === detectionRequestId.current) {
        setDetectionDetailLoading(false)
      }
    }
  }

  function handleCloseDetection() {
    detectionRequestId.current += 1
    setSelectedDetection(null)
    setDetectionDetailLoading(false)
    setDetectionDetailError('')
  }

  async function handleSelectEvent(event: EventRecord) {
    setActiveView('events')
    const requestId = ++eventRequestId.current
    setSelectedEvent(null)
    setEventError('')
    setEventDetailLoading(true)

    try {
      const detail = await getEventDetail(event.event_id)
      if (requestId === eventRequestId.current) {
        setSelectedEvent(detail)
      }
    } catch (err) {
      if (requestId === eventRequestId.current) {
        setEventError(
          err instanceof Error ? err.message : 'Unable to load event evidence.',
        )
      }
    } finally {
      if (requestId === eventRequestId.current) {
        setEventDetailLoading(false)
      }
    }
  }

  function handleCloseEvent() {
    eventRequestId.current += 1
    setSelectedEvent(null)
    setEventDetailLoading(false)
    setEventError('')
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

  useEffect(() => {
    if (!analyst || activeView !== 'detection-rules') return

    let cancelled = false
    setRuleLoading(true)
    setRuleError('')

    getDetectionRules()
      .then((rules) => {
        if (!cancelled) setDetectionRules(rules)
      })
      .catch((err) => {
        if (!cancelled) {
          setRuleError(
            err instanceof Error ? err.message : 'Unable to load detection rules.',
          )
        }
      })
      .finally(() => {
        if (!cancelled) setRuleLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [analyst, activeView])

  useEffect(() => {
    if (!analyst || activeView !== 'connectors') return

    let cancelled = false

    async function loadConnectorData() {
      setConnectorLoading(true)
      setConnectorError('')

      try {
        const records = await getConnectors({ limit: 200 })

        if (cancelled) return
        setConnectors(records)

        const runtimeResults = await Promise.all(
          records.map(async (connector) => {
            try {
              const runtime = await getConnectorRuntime(connector.connector_id)
              return [connector.connector_id, runtime] as const
            } catch {
              return [connector.connector_id, null] as const
            }
          }),
        )

        if (!cancelled) {
          setConnectorRuntime((current) => {
            const next = { ...current }
            for (const [connectorId, runtime] of runtimeResults) {
              if (runtime) next[connectorId] = runtime
              else delete next[connectorId]
            }
            return next
          })
        }
      } catch (err) {
        if (!cancelled) {
          setConnectorError(
            err instanceof Error ? err.message : 'Unable to load connectors.',
          )
        }
      } finally {
        if (!cancelled) setConnectorLoading(false)
      }
    }

    loadConnectorData()
    const timer = window.setInterval(loadConnectorData, 15000)

    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [analyst, activeView])

  useEffect(() => {
    if (!analyst) {
      setSystemHealth('checking')
      setHealthLastChecked(null)
      return
    }

    let cancelled = false

    async function checkSystemHealth() {
      try {
        await getHealth()
        if (!cancelled) setSystemHealth('healthy')
      } catch {
        if (!cancelled) setSystemHealth('unavailable')
      } finally {
        if (!cancelled) setHealthLastChecked(new Date())
      }
    }

    checkSystemHealth()
    const timer = window.setInterval(checkSystemHealth, 30000)

    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [analyst])

  useEffect(() => {
    if (!analyst) {
      setEventSourceTypes([])
      setEventSourceFilter('all')
      return
    }

    let cancelled = false

    getEventSourceTypes()
      .then((types) => {
        if (!cancelled) setEventSourceTypes(types)
      })
      .catch(() => {
        if (!cancelled) setEventSourceTypes([])
      })

    return () => {
      cancelled = true
    }
  }, [analyst])

  useEffect(() => {
    if (!analyst) return

    let cancelled = false
    const timer = window.setTimeout(async () => {
      setEventListLoading(true)
      setEventListError('')

      try {
        const filters = {
          search: eventSearch,
          source_type: eventSourceFilter === 'all' ? undefined : eventSourceFilter,
          severity: eventSeverityFilter === 'all' ? undefined : eventSeverityFilter,
        }

        const [records, countResult] = await Promise.all([
          getEvents({
            ...filters,
            limit: EVENT_PAGE_SIZE + 1,
            offset: eventPage * EVENT_PAGE_SIZE,
          }),
          getEventCount(filters),
        ])

        if (!cancelled) {
          setEvents(records.slice(0, EVENT_PAGE_SIZE))
          setEventHasMore(records.length > EVENT_PAGE_SIZE)
          setEventTotalCount(countResult.total)
        }
      } catch (err) {
        if (!cancelled) {
          setEventListError(
            err instanceof Error ? err.message : 'Unable to load event records.',
          )
          setEvents([])
          setEventHasMore(false)
          setEventTotalCount(0)
        }
      } finally {
        if (!cancelled) setEventListLoading(false)
      }
    }, 300)

    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [analyst, eventPage, eventSearch, eventSourceFilter, eventSeverityFilter])

  function resetConnectorForm() {
    setConnectorFormOpen(false)
    setConnectorEditingId(null)
    setConnectorName('')
    setConnectorPath('')
    setConnectorManagerName('')
    setConnectorEnabled(false)
  }

  function handleOpenConnectorForm(connector?: Connector) {
    setConnectorError('')
    setConnectorEditingId(connector?.connector_id ?? null)
    setConnectorName(connector?.name ?? '')
    setConnectorPath(connector?.configuration.jsonl_path ?? '')
    setConnectorManagerName(connector?.configuration.manager_name ?? '')
    setConnectorEnabled(connector?.enabled ?? false)
    setConnectorFormOpen(true)
  }

  async function handleSaveConnector(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (analyst?.role !== 'admin' || connectorAction) return

    const name = connectorName.trim()
    const jsonlPath = connectorPath.trim()
    const managerName = connectorManagerName.trim()

    if (!name || !jsonlPath) {
      setConnectorError('Connector name and JSONL file path are required.')
      return
    }

    const configuration = {
      jsonl_path: jsonlPath,
      manager_name: managerName || null,
    }

    setConnectorAction('save')
    setConnectorError('')

    try {
      if (connectorEditingId) {
        await updateConnector(connectorEditingId, {
          name,
          enabled: connectorEnabled,
          configuration,
        })
      } else {
        await createConnector({
          name,
          connector_type: 'wazuh_jsonl',
          enabled: connectorEnabled,
          configuration,
        })
      }

      resetConnectorForm()
      await loadConnectors()
    } catch (err) {
      setConnectorError(
        err instanceof Error ? err.message : 'Unable to save connector.',
      )
    } finally {
      setConnectorAction(null)
    }
  }

  async function handleToggleConnector(connector: Connector) {
    if (analyst?.role !== 'admin' || connectorAction) return

    setConnectorAction(connector.connector_id)
    setConnectorError('')

    try {
      await updateConnector(connector.connector_id, {
        enabled: !connector.enabled,
      })
      await loadConnectors()
    } catch (err) {
      setConnectorError(
        err instanceof Error ? err.message : 'Unable to update connector.',
      )
    } finally {
      setConnectorAction(null)
    }
  }

  function updateRuleDraft(
    ruleId: string,
    field: 'threshold' | 'windowSeconds',
    value: string,
  ) {
    const rule = detectionRules.find((item) => item.rule_id === ruleId)

    setRuleParameterDrafts((current) => ({
      ...current,
      [ruleId]: {
        threshold: current[ruleId]?.threshold ?? String(rule?.threshold ?? ''),
        windowSeconds: current[ruleId]?.windowSeconds ?? String(rule?.window_seconds ?? ''),
        [field]: value,
      },
    }))
  }

  function applyUpdatedRule(updated: DetectionRule) {
    setDetectionRules((current) =>
      current.map((item) =>
        item.rule_id === updated.rule_id ? updated : item,
      ),
    )
    setRuleParameterDrafts((current) => ({
      ...current,
      [updated.rule_id]: {
        threshold: String(updated.threshold ?? ''),
        windowSeconds: String(updated.window_seconds ?? ''),
      },
    }))
  }

  async function handleToggleDetectionRule(rule: DetectionRule) {
    if (analyst?.role !== 'admin' || ruleUpdating) return

    setRuleUpdating(rule.rule_id)
    setRuleError('')

    try {
      const updated = await updateDetectionRule(rule.rule_id, {
        enabled: !rule.enabled,
      })
      applyUpdatedRule(updated)
    } catch (err) {
      setRuleError(
        err instanceof Error ? err.message : 'Unable to update detection rule.',
      )
    } finally {
      setRuleUpdating(null)
    }
  }

  async function handleSaveRuleParameters(rule: DetectionRule) {
    if (analyst?.role !== 'admin' || ruleUpdating) return

    const draft = ruleParameterDrafts[rule.rule_id] ?? {
      threshold: String(rule.threshold ?? ''),
      windowSeconds: String(rule.window_seconds ?? ''),
    }
    const threshold = Number(draft.threshold)
    const windowSeconds = Number(draft.windowSeconds)

    if (
      !Number.isInteger(threshold) || threshold < 2 || threshold > 1000
    ) {
      setRuleError('Threshold must be a whole number between 2 and 1000.')
      return
    }

    if (
      !Number.isInteger(windowSeconds) ||
      windowSeconds < 1 ||
      windowSeconds > 86400
    ) {
      setRuleError('Window must be a whole number between 1 and 86400 seconds.')
      return
    }

    setRuleUpdating(rule.rule_id)
    setRuleError('')

    try {
      const updated = await updateDetectionRule(rule.rule_id, {
        threshold,
        window_seconds: windowSeconds,
      })
      applyUpdatedRule(updated)
    } catch (err) {
      setRuleError(
        err instanceof Error ? err.message : 'Unable to save detection parameters.',
      )
    } finally {
      setRuleUpdating(null)
    }
  }

  async function handleResetRuleParameters(rule: DetectionRule) {
    if (analyst?.role !== 'admin' || ruleUpdating) return

    setRuleUpdating(rule.rule_id)
    setRuleError('')

    try {
      const updated = await updateDetectionRule(rule.rule_id, {
        threshold: null,
        window_seconds: null,
      })
      applyUpdatedRule(updated)
    } catch (err) {
      setRuleError(
        err instanceof Error ? err.message : 'Unable to reset detection parameters.',
      )
    } finally {
      setRuleUpdating(null)
    }
  }

  async function handleExportEvents() {
    setEventExportError('')
    setEventExporting(true)

    try {
      await exportEvents({
        search: eventSearch,
        source_type: eventSourceFilter === 'all' ? undefined : eventSourceFilter,
        severity: eventSeverityFilter === 'all' ? undefined : eventSeverityFilter,
      })
    } catch (err) {
      setEventExportError(
        err instanceof Error ? err.message : 'Unable to export event records.',
      )
    } finally {
      setEventExporting(false)
    }
  }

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
    setEvents([])
    setEventPage(0)
    setEventHasMore(false)
    setEventTotalCount(0)
    setEventListError('')
    handleCloseEvent()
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
  const openCount = incidentStatistics?.statuses.open ?? 0
  const investigatingCount = incidentStatistics?.statuses.investigating ?? 0
  const incidentSeverityCounts = {
    critical: incidentStatistics?.severity.critical ?? 0,
    high: incidentStatistics?.severity.high ?? 0,
    medium: incidentStatistics?.severity.medium ?? 0,
    low: incidentStatistics?.severity.low ?? 0,
    info: incidentStatistics?.severity.info ?? 0,
  }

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
        <button className={activeView === 'events' ? 'nav-item active' : 'nav-item'} onClick={() => { setActiveView('events'); handleCloseEvent() }}>▤ <span>Events</span><b>{events.length}</b></button>
        <button className={activeView === 'detection-rules' ? 'nav-item active' : 'nav-item'} onClick={() => setActiveView('detection-rules')}>⚙ <span>Detection Rules</span></button>
        <button className={activeView === 'connectors' ? 'nav-item active' : 'nav-item'} onClick={() => setActiveView('connectors')}>⇄ <span>Connectors</span><b>{connectors.length}</b></button>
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
              <h1>{activeView === 'overview' ? 'Security overview' : activeView === 'detections' ? 'Security detections' : activeView === 'events' ? 'Event records' : activeView === 'detection-rules' ? 'Detection rule management' : activeView === 'connectors' ? 'Data source connectors' : 'Incident management'}</h1>
              <p className="muted">Live records retrieved from PHYLON SENTINEL.</p>
            </div>
            <button className="refresh-button" onClick={loadDashboard} disabled={dataLoading}>
              {dataLoading ? 'Refreshing...' : '↻ Refresh data'}
            </button>
          </div>

          {dataError && <div className="data-error" role="alert">{dataError}</div>}

          {activeView === 'overview' && (
            <>
              <section className="system-health-panel">
                <div className="section-heading">
                  <div>
                    <h2>System Health</h2>
                    <p className="muted">Backend and database connectivity</p>
                  </div>
                  <span className={`health-indicator ${systemHealth}`}>
                    <span className="health-dot" />
                    {systemHealth === 'healthy'
                      ? 'OPERATIONAL'
                      : systemHealth === 'unavailable'
                        ? 'UNAVAILABLE'
                        : 'CHECKING'}
                  </span>
                </div>

                <div className="health-grid">
                  <article className="health-item">
                    <span>API SERVICE</span>
                    <strong className={systemHealth}>
                      {systemHealth === 'healthy'
                        ? 'Connected'
                        : systemHealth === 'unavailable'
                          ? 'Unavailable'
                          : 'Checking...'}
                    </strong>
                  </article>
                  <article className="health-item">
                    <span>DATABASE</span>
                    <strong className={systemHealth}>
                      {systemHealth === 'healthy'
                        ? 'Reachable'
                        : systemHealth === 'unavailable'
                          ? 'Unavailable'
                          : 'Checking...'}
                    </strong>
                  </article>
                  <article className="health-item">
                    <span>LAST CHECKED</span>
                    <strong>
                      {healthLastChecked
                        ? healthLastChecked.toLocaleTimeString()
                        : 'Not checked yet'}
                    </strong>
                  </article>
                </div>
              </section>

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

              <section className="severity-panel">
                <div className="section-heading">
                  <div>
                    <h2>Incident severity breakdown</h2>
                    <p className="muted">Across all recorded incidents</p>
                  </div>
                  <span className="record-count">{incidentStatistics?.total ?? '—'} incidents</span>
                </div>
                <div className="severity-grid">
                  {Object.entries(incidentSeverityCounts).map(([severity, count]) => (
                    <article className={`severity-tile ${severity}`} key={severity}>
                      <span>{severity.toUpperCase()}</span>
                      <strong>{count}</strong>
                    </article>
                  ))}
                </div>
              </section>

              <section className="data-panel recent-incidents-panel">
                <div className="table-heading">
                  <div>
                    <h2>Recent Incidents</h2>
                    <p>Most recent incident records</p>
                  </div>
                  <span className="record-count">{incidents.length} loaded</span>
                </div>

                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>INCIDENT</th>
                        <th>SEVERITY</th>
                        <th>STATUS</th>
                        <th>LAST ACTIVITY</th>
                      </tr>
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
                          <td>
                            <span className={`status-badge ${item.status}`}>
                              {item.status}
                            </span>
                          </td>
                          <td>{formatDate(item.last_seen)}</td>
                        </tr>
                      ))}
                      {!incidents.length && (
                        <tr>
                          <td colSpan={4} className="empty-state">
                            {dataLoading ? 'Loading incidents...' : 'No incident records found.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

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
          {activeView === 'detections' && detectionDetailLoading && (
            <section className="data-panel">
              <p className="timeline-message">Loading detection evidence...</p>
            </section>
          )}
          {activeView === 'detections' && detectionDetailError && !selectedDetection && (
            <section className="data-panel">
              <div className="data-error" role="alert">{detectionDetailError}</div>
              <button className="back-button" onClick={handleCloseDetection}>
                ← Back to detections
              </button>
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
                  <div className="table-heading">
                    <div>
                      <h3>Associated source events</h3>
                      <p>Source records linked to this detection · Select an event to inspect its evidence</p>
                    </div>
                    <span className="record-count">{selectedDetection.events.length} events</span>
                  </div>

                  {selectedDetection.events.length ? (
                    <div className="table-scroll">
                      <table>
                        <thead>
                          <tr>
                            <th>EVENT ID</th>
                            <th>SOURCE TYPE</th>
                            <th>HOST</th>
                            <th>SOURCE IP</th>
                            <th>USERNAME</th>
                            <th>SEVERITY</th>
                            <th>CATEGORY</th>
                            <th>ACTION</th>
                            <th>TIMESTAMP</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedDetection.events.map((event) => (
                            <tr key={event.event_id}>
                              <td>
                                <button
                                  className="incident-link"
                                  onClick={() => handleSelectEvent(event)}
                                >
                                  {event.event_id.slice(0, 16)}
                                </button>
                                <small className="mono">{event.content_hash.slice(0, 12)}</small>
                              </td>
                              <td>{event.source_type}</td>
                              <td>{eventField(event, 'host', 'hostname', 'source_host')}</td>
                              <td>{eventField(event, 'source_ip')}</td>
                              <td>{eventField(event, 'username')}</td>
                              <td><SeverityBadge severity={eventField(event, 'severity').toLowerCase()} /></td>
                              <td>{eventField(event, 'event_category', 'category')}</td>
                              <td>{eventField(event, 'event_action', 'action')}</td>
                              <td>{formatDate(event.event_timestamp)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="timeline-message">No linked source event records were returned.</p>
                  )}
                </div>

                <div className="investigation-section">
                  <h3>Related incident</h3>
                  {relatedIncident ? (
                    <div className="related-incident">
                      <button
                        className="incident-link"
                        onClick={() => handleSelectIncident(relatedIncident)}
                      >
                        {relatedIncident.title}
                      </button>
                      <div className="detail-meta">
                        <SeverityBadge severity={relatedIncident.severity} />
                        <span className={`status-badge ${relatedIncident.status}`}>
                          {relatedIncident.status}
                        </span>
                        <span className="mono">{relatedIncident.incident_id}</span>
                      </div>
                    </div>
                  ) : (
                    <p className="timeline-message">
                      No incident is currently associated with this detection.
                    </p>
                  )}
                </div>

                <div className="investigation-section">
                  <h3>Detection attributes</h3>
                  <pre>{JSON.stringify(selectedDetection.attributes, null, 2)}</pre>
                </div>
              </section>
            </section>
          )}


          {activeView === 'events' && (
            <section className="investigation-view">
              {eventDetailLoading ? (
                <section className="data-panel">
                  <p className="timeline-message">Loading event evidence...</p>
                </section>
              ) : selectedEvent ? (
                <>
                  <div className="investigation-header">
                    <button className="back-button" onClick={handleCloseEvent}>
                      ← Back to events
                    </button>
                    <span className="record-count">EVENT EVIDENCE</span>
                  </div>

                  <section className="data-panel investigation-panel">
                    <div className="table-heading">
                      <div>
                        <p className="eyebrow">SOURCE EVENT RECORD</p>
                        <h2>Event details</h2>
                        <p className="mono">{selectedEvent.event_id}</p>
                      </div>
                      <span className="record-count">{selectedEvent.source_type}</span>
                    </div>

                    <div className="incident-detail-grid">
                      <article className="detail-card"><span>EVENT TIMESTAMP</span><strong>{formatDate(selectedEvent.event_timestamp)}</strong></article>
                      <article className="detail-card"><span>RECEIVED AT</span><strong>{formatDate(selectedEvent.received_at)}</strong></article>
                      <article className="detail-card"><span>SOURCE TYPE</span><strong>{selectedEvent.source_type}</strong></article>
                      <article className="detail-card"><span>SOURCE ID</span><strong className="mono">{selectedEvent.source_id}</strong></article>
                      <article className="detail-card"><span>SOURCE RECORD ID</span><strong className="mono">{selectedEvent.source_record_id}</strong></article>
                      <article className="detail-card"><span>PAYLOAD FORMAT</span><strong>{selectedEvent.raw_payload_format}</strong></article>
                      <article className="detail-card"><span>SCHEMA VERSION</span><strong>{selectedEvent.schema_version}</strong></article>
                      <article className="detail-card"><span>CONTENT HASH</span><strong className="mono hash-value">{selectedEvent.content_hash}</strong></article>
                    </div>

                    <div className="investigation-section">
                      <h3>Normalized event</h3>
                      <pre>{JSON.stringify(selectedEvent.normalized_payload, null, 2)}</pre>
                    </div>

                    <div className="investigation-section">
                      <h3>Original raw payload</h3>
                      <pre>{selectedEvent.raw_payload}</pre>
                    </div>
                  </section>
                </>
              ) : (
                <section className="data-panel">
                  <div className="table-heading">
                    <div><h2>Event records</h2><p>Persisted source evidence · Select a record to inspect its payload</p></div>
                    <span className="record-count">{events.length} loaded</span>
                  </div>

                  <div className="detection-filters">
                    <input
                      type="search"
                      placeholder="Search event ID, source, host, category or action..."
                      value={eventSearch}
                      onChange={(event) => {
                        setEventSearch(event.target.value)
                        setEventPage(0)
                      }}
                      aria-label="Search event records"
                    />
                    <button className="back-button" onClick={() => {
                      setEventSearch('')
                      setEventPage(0)
                    }}>
                      Clear search
                    </button>
                    <select
                      value={eventSourceFilter}
                      onChange={(event) => {
                        setEventSourceFilter(event.target.value)
                        setEventPage(0)
                      }}
                      aria-label="Filter events by source type"
                    >
                      <option value="all">All source types</option>
                      {eventSourceTypes.map((sourceType) => (
                        <option key={sourceType} value={sourceType}>
                          {sourceType.toUpperCase()}
                        </option>
                      ))}
                    </select>
                    <select
                      value={eventSeverityFilter}
                      onChange={(event) => {
                        setEventSeverityFilter(event.target.value)
                        setEventPage(0)
                      }}
                      aria-label="Filter events by severity"
                    >
                      <option value="all">All severities</option>
                      <option value="info">INFO</option>
                      <option value="low">LOW</option>
                      <option value="medium">MEDIUM</option>
                      <option value="high">HIGH</option>
                      <option value="critical">CRITICAL</option>
                    </select>
                    <button
                      className="back-button"
                      onClick={handleExportEvents}
                      disabled={eventExporting || eventListLoading || eventTotalCount === 0}
                    >
                      {eventExporting ? 'Exporting...' : 'Export CSV'}
                    </button>
                  </div>

                  {eventExportError && <div className="data-error" role="alert">{eventExportError}</div>}
                  {eventListLoading && <p className="timeline-message">Loading event records...</p>}
                  {eventListError && <div className="data-error" role="alert">{eventListError}</div>}
                  {eventError && <div className="data-error" role="alert">{eventError}</div>}

                  <div className="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>EVENT ID</th>
                          <th>SOURCE TYPE</th>
                          <th>HOST</th>
                          <th>SOURCE IP</th>
                          <th>USERNAME</th>
                          <th>SEVERITY</th>
                          <th>CATEGORY</th>
                          <th>ACTION</th>
                          <th>TIMESTAMP</th>
                        </tr>
                      </thead>
                      <tbody>
                        {events.map((item) => (
                          <tr key={item.event_id}>
                            <td>
                              <button className="incident-link" onClick={() => handleSelectEvent(item)}>
                                {item.event_id.slice(0, 16)}
                              </button>
                              <small className="mono">{item.content_hash.slice(0, 12)}</small>
                            </td>
                            <td>{item.source_type}</td>
                            <td>{eventField(item, 'host', 'hostname', 'source_host')}</td>
                            <td>{eventField(item, 'source_ip')}</td>
                            <td>{eventField(item, 'username')}</td>
                            <td><SeverityBadge severity={eventField(item, 'severity').toLowerCase()} /></td>
                            <td>{eventField(item, 'event_category', 'category')}</td>
                            <td>{eventField(item, 'event_action', 'action')}</td>
                            <td>{formatDate(item.event_timestamp)}</td>
                          </tr>
                        ))}
                        {!events.length && !eventListLoading && (
                          <tr><td colSpan={9} className="empty-state">
                            {eventListError ? 'Unable to retrieve event records.' : 'No event records found.'}
                          </td></tr>
                        )}
                      </tbody>
                    </table>
                  </div>

                  <div className="pagination-controls">
                    <span className="record-count">
                      {eventTotalCount} matching {eventTotalCount === 1 ? 'event' : 'events'} · Showing {events.length} · Page {eventPage + 1}
                    </span>
                    <div>
                      <button
                        className="back-button"
                        disabled={eventPage === 0 || eventListLoading}
                        onClick={() => setEventPage((page) => Math.max(0, page - 1))}
                      >
                        ← Previous
                      </button>
                      <button
                        className="back-button"
                        disabled={!eventHasMore || eventListLoading}
                        onClick={() => setEventPage((page) => page + 1)}
                      >
                        Next →
                      </button>
                    </div>
                  </div>
                </section>
              )}
            </section>
          )}

          {activeView === 'detection-rules' && (
            <section className="data-panel rules-panel">
              <div className="table-heading">
                <div>
                  <p className="eyebrow">DETECTION CONFIGURATION</p>
                  <h2>Built-in detection rules</h2>
                  <p>Manage which detection rules are active in the event processing pipeline.</p>
                </div>
                <span className="record-count">
                  {detectionRules.filter((rule) => rule.enabled).length} / {detectionRules.length} enabled
                </span>
              </div>

              {analyst.role === 'admin' ? (
                <p className="rules-note">Administrator access · Changes are recorded in the security audit log.</p>
              ) : (
                <p className="rules-note">Read-only access · Contact an administrator to change rule settings.</p>
              )}

              {ruleError && <div className="data-error" role="alert">{ruleError}</div>}
              {ruleLoading && <p className="timeline-message">Loading detection rules...</p>}

              {!ruleLoading && !ruleError && detectionRules.length === 0 && (
                <div className="empty-state">No detection rules are currently available.</div>
              )}

              {!ruleLoading && detectionRules.length > 0 && (
                <div className="detection-rule-grid">
                  {detectionRules.map((rule) => (
                    <article className="detection-rule-card" key={rule.rule_id}>
                      <div className="rule-card-top">
                        <span className="mono id-chip">{rule.rule_id}</span>
                        <span className={`rule-state ${rule.enabled ? 'enabled' : 'disabled'}`}>
                          <span />
                          {rule.enabled ? 'ENABLED' : 'DISABLED'}
                        </span>
                      </div>

                      <h3>{rule.name}</h3>
                      <p className="rule-description">{rule.description}</p>

                      <div className="rule-source">
                        <span>DATA SOURCE</span>
                        <strong>{rule.data_source}</strong>
                      </div>

                      {rule.threshold !== null && rule.window_seconds !== null ? (
                        <div className="rule-parameters">
                          <div className="rule-parameters-heading">
                            <span>DETECTION PARAMETERS</span>
                            <small>
                              Defaults: {rule.default_threshold} attempts / {rule.default_window_seconds}s
                            </small>
                          </div>

                          {analyst.role === 'admin' ? (
                            <>
                              <div className="rule-parameter-fields">
                                <label>
                                  Threshold (attempts)
                                  <input
                                    type="number"
                                    min="2"
                                    max="1000"
                                    step="1"
                                    value={ruleParameterDrafts[rule.rule_id]?.threshold ?? String(rule.threshold)}
                                    onChange={(event) => updateRuleDraft(rule.rule_id, 'threshold', event.target.value)}
                                    disabled={ruleUpdating !== null}
                                  />
                                </label>
                                <label>
                                  Window (seconds)
                                  <input
                                    type="number"
                                    min="1"
                                    max="86400"
                                    step="1"
                                    value={ruleParameterDrafts[rule.rule_id]?.windowSeconds ?? String(rule.window_seconds)}
                                    onChange={(event) => updateRuleDraft(rule.rule_id, 'windowSeconds', event.target.value)}
                                    disabled={ruleUpdating !== null}
                                  />
                                </label>
                              </div>
                              <div className="rule-parameter-actions">
                                <button
                                  className="rule-parameter-save"
                                  disabled={ruleUpdating !== null}
                                  onClick={() => handleSaveRuleParameters(rule)}
                                >
                                  {ruleUpdating === rule.rule_id ? 'Saving...' : 'Save parameters'}
                                </button>
                                <button
                                  className="rule-parameter-reset"
                                  disabled={ruleUpdating !== null}
                                  onClick={() => handleResetRuleParameters(rule)}
                                >
                                  Use defaults
                                </button>
                              </div>
                            </>
                          ) : (
                            <p className="rule-parameter-readonly">
                              {rule.threshold} attempts within {rule.window_seconds} seconds
                            </p>
                          )}
                        </div>
                      ) : (
                        <div className="rule-parameters">
                          <span className="rule-parameters-heading">CONFIGURATION</span>
                          <p className="rule-parameter-readonly">
                            No configurable threshold or time window.
                          </p>
                        </div>
                      )}

                      <div className="rule-card-footer">
                        <span className="rule-default">
                          Default: {rule.default_enabled ? 'Enabled' : 'Disabled'}
                        </span>
                        {analyst.role === 'admin' && (
                          <button
                            className={`rule-toggle ${rule.enabled ? 'disable' : 'enable'}`}
                            disabled={ruleUpdating !== null}
                            onClick={() => handleToggleDetectionRule(rule)}
                          >
                            {ruleUpdating === rule.rule_id
                              ? 'Saving...'
                              : rule.enabled
                                ? 'Disable rule'
                                : 'Enable rule'}
                          </button>
                        )}
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>
          )}

          {activeView === 'connectors' && (
            <section className="data-panel connectors-panel">
              <div className="table-heading connector-heading">
                <div>
                  <p className="eyebrow">DATA SOURCE MANAGEMENT</p>
                  <h2>Wazuh JSONL connectors</h2>
                  <p>Manage ingestion sources and monitor their runtime health.</p>
                </div>
                <div className="connector-heading-actions">
                  <span className="record-count">{connectors.length} configured</span>
                  <button
                    className="refresh-button"
                    onClick={loadConnectors}
                    disabled={connectorLoading || connectorAction !== null}
                  >
                    {connectorLoading ? 'Refreshing...' : '↻ Refresh'}
                  </button>
                  {analyst.role === 'admin' && (
                    <button
                      className="connector-primary-button"
                      onClick={() => handleOpenConnectorForm()}
                      disabled={connectorAction !== null}
                    >
                      + Add connector
                    </button>
                  )}
                </div>
              </div>

              {analyst.role === 'admin' ? (
                <p className="rules-note">Administrator access · Connector changes are recorded in the security audit log.</p>
              ) : (
                <p className="rules-note">Read-only access · Contact an administrator to add or change data sources.</p>
              )}

              <div className="connector-summary-grid">
                <article className="connector-summary-card">
                  <span>TOTAL CONNECTORS</span>
                  <strong>{connectors.length}</strong>
                  <small>Configured data sources</small>
                </article>
                <article className="connector-summary-card">
                  <span>ENABLED</span>
                  <strong>{connectors.filter((item) => item.enabled).length}</strong>
                  <small>Configured to ingest</small>
                </article>
                <article className="connector-summary-card">
                  <span>RUNNING</span>
                  <strong>{connectors.filter((item) => connectorRuntime[item.connector_id]?.status === 'running').length}</strong>
                  <small>Runtime reports healthy</small>
                </article>
                <article className="connector-summary-card">
                  <span>DEGRADED / FAILED</span>
                  <strong>{connectors.filter((item) => {
                    const status = connectorRuntime[item.connector_id]?.status
                    return status === 'degraded' || status === 'failed'
                  }).length}</strong>
                  <small>Require investigation</small>
                </article>
              </div>

              {connectorError && <div className="data-error" role="alert">{connectorError}</div>}

              {connectorFormOpen && analyst.role === 'admin' && (
                <form className="connector-form" onSubmit={handleSaveConnector}>
                  <div className="connector-form-heading">
                    <div>
                      <p className="eyebrow">{connectorEditingId ? 'UPDATE DATA SOURCE' : 'NEW DATA SOURCE'}</p>
                      <h3>{connectorEditingId ? 'Edit connector' : 'Add Wazuh JSONL connector'}</h3>
                    </div>
                    <button
                      type="button"
                      className="rule-parameter-reset"
                      onClick={resetConnectorForm}
                      disabled={connectorAction !== null}
                    >
                      Cancel
                    </button>
                  </div>

                  <div className="connector-form-grid">
                    <label>
                      Connector name
                      <input
                        type="text"
                        maxLength={100}
                        value={connectorName}
                        onChange={(event) => setConnectorName(event.target.value)}
                        placeholder="Production Wazuh manager"
                        required
                        disabled={connectorAction !== null}
                      />
                    </label>
                    <label>
                      JSONL file path
                      <input
                        type="text"
                        maxLength={4096}
                        value={connectorPath}
                        onChange={(event) => setConnectorPath(event.target.value)}
                        placeholder="/var/ossec/logs/alerts/alerts.json"
                        required
                        disabled={connectorAction !== null}
                      />
                    </label>
                    <label>
                      Manager name <span>(optional)</span>
                      <input
                        type="text"
                        maxLength={100}
                        value={connectorManagerName}
                        onChange={(event) => setConnectorManagerName(event.target.value)}
                        placeholder="wazuh-manager-01"
                        disabled={connectorAction !== null}
                      />
                    </label>
                    <label className="connector-enabled-field">
                      <input
                        type="checkbox"
                        checked={connectorEnabled}
                        onChange={(event) => setConnectorEnabled(event.target.checked)}
                        disabled={connectorAction !== null}
                      />
                      Enable ingestion
                    </label>
                  </div>

                  <div className="connector-form-footer">
                    <span>Connector type: <strong>Wazuh JSONL</strong></span>
                    <button
                      type="submit"
                      className="connector-primary-button"
                      disabled={connectorAction !== null}
                    >
                      {connectorAction === 'save' ? 'Saving...' : connectorEditingId ? 'Save changes' : 'Create connector'}
                    </button>
                  </div>
                </form>
              )}

              {connectorLoading && connectors.length === 0 && (
                <p className="timeline-message">Loading connectors...</p>
              )}

              {!connectorLoading && connectors.length === 0 && !connectorError && (
                <div className="empty-state">
                  No connectors configured yet. {analyst.role === 'admin' ? 'Add a Wazuh JSONL connector to begin ingesting data.' : 'Ask an administrator to configure a data source.'}
                </div>
              )}

              {connectors.length > 0 && (
                <div className="table-wrap connector-table-wrap">
                  <table className="data-table connector-table">
                    <thead>
                      <tr>
                        <th>CONNECTOR</th>
                        <th>TYPE</th>
                        <th>ENABLED</th>
                        <th>RUNTIME</th>
                        <th>LAST RUN</th>
                        <th>LAST SUCCESS</th>
                        <th>FAILURES</th>
                        {analyst.role === 'admin' && <th>ACTIONS</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {connectors.map((connector) => {
                        const runtime = connectorRuntime[connector.connector_id]
                        const runtimeStatus = runtime?.status ?? 'unavailable'

                        return (
                          <tr key={connector.connector_id}>
                            <td>
                              <div className="connector-name-cell">
                                <strong>{connector.name}</strong>
                                <small className="mono">{connector.connector_id}</small>
                                {connector.configuration.manager_name && (
                                  <small>Manager: {connector.configuration.manager_name}</small>
                                )}
                              </div>
                            </td>
                            <td>Wazuh JSONL</td>
                            <td>
                              <span className={`rule-state ${connector.enabled ? 'enabled' : 'disabled'}`}>
                                <span />
                                {connector.enabled ? 'ENABLED' : 'DISABLED'}
                              </span>
                            </td>
                            <td>
                              <span className={`connector-runtime-state ${runtimeStatus}`}>
                                <span />
                                {!runtime ? 'UNAVAILABLE' : runtimeStatus.replace('_', ' ').toUpperCase()}
                              </span>
                            </td>
                            <td>{runtime?.last_run_at ? formatDate(runtime.last_run_at) : '—'}</td>
                            <td>{runtime?.last_success_at ? formatDate(runtime.last_success_at) : '—'}</td>
                            <td>{runtime ? runtime.consecutive_failures : '—'}</td>
                            {analyst.role === 'admin' && (
                              <td>
                                <div className="connector-row-actions">
                                  <button
                                    type="button"
                                    className="rule-parameter-reset"
                                    onClick={() => handleOpenConnectorForm(connector)}
                                    disabled={connectorAction !== null}
                                  >
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    className={`rule-toggle ${connector.enabled ? 'disable' : 'enable'}`}
                                    onClick={() => handleToggleConnector(connector)}
                                    disabled={connectorAction !== null}
                                  >
                                    {connectorAction === connector.connector_id
                                      ? 'Saving...'
                                      : connector.enabled ? 'Disable' : 'Enable'}
                                  </button>
                                </div>
                              </td>
                            )}
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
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

                <section className="data-panel investigation-panel ai-analysis-panel">
                  <div className="ai-panel-heading">
                    <div>
                      <p className="eyebrow">INVESTIGATION ASSISTANCE</p>
                      <h2>AI-assisted analysis</h2>
                      <p>Evidence-grounded assessment · Advisory only</p>
                    </div>
                    {analyst && ['admin', 'analyst'].includes(analyst.role) && (
                      <button
                        className="ai-run-button"
                        onClick={handleRequestAIAnalysis}
                        disabled={aiAnalysisRequesting || aiAnalysisLoading}
                      >
                        {aiAnalysisRequesting ? 'Analysing…' : 'Run AI analysis'}
                      </button>
                    )}
                  </div>

                  <div className="ai-advisory-note">
                    AI output is advisory. Verify cited evidence before drawing conclusions.
                    AI does not change incident severity or status and cannot execute actions.
                  </div>

                  {aiAnalysisLoading && (
                    <p className="timeline-message">Loading AI analysis history…</p>
                  )}

                  {aiAnalysisError && (
                    <div className="data-error" role="alert">{aiAnalysisError}</div>
                  )}

                  {!aiAnalysisLoading && !aiAnalysisError && aiAnalyses.length === 0 && (
                    <p className="timeline-message">
                      No AI analysis is available for this incident yet.
                      {analyst && ['admin', 'analyst'].includes(analyst.role)
                        ? ' Run an analysis to generate an evidence-grounded assessment.'
                        : ' An analyst or administrator can request an analysis.'}
                    </p>
                  )}

                  {aiAnalyses.map((analysis) => (
                    <article className="ai-analysis-record" key={analysis.analysis_id}>
                      <div className="ai-analysis-record-heading">
                        <div>
                          <span className={`ai-status-badge ${analysis.status}`}>
                            {analysis.status}
                          </span>
                          <span className="ai-provider-label">
                            {analysis.provider} · {analysis.model}
                          </span>
                        </div>
                        <time>{formatDate(analysis.created_at)}</time>
                      </div>

                      <div className="ai-analysis-meta">
                        <span>Prompt: {analysis.prompt_version}</span>
                        <span>Evidence version: {analysis.evidence_snapshot_version}</span>
                        <span className="mono">
                          Snapshot SHA-256: {analysis.evidence_snapshot_hash}
                        </span>
                      </div>

                      {analysis.status === 'failed' && (
                        <div className="ai-failure-message" role="status">
                          Analysis did not complete.
                          {analysis.failure_code && (
                            <span> Failure code: {analysis.failure_code.replaceAll('_', ' ')}</span>
                          )}
                        </div>
                      )}

                      {analysis.status === 'succeeded' && analysis.result && (
                        <>
                          <section className="ai-result-section">
                            <h3>Summary</h3>
                            <p>{analysis.result.summary}</p>
                          </section>

                          <section className="ai-result-section">
                            <h3>Findings ({analysis.result.findings.length})</h3>
                            <div className="ai-finding-list">
                              {analysis.result.findings.map((finding, index) => (
                                <article
                                  className="ai-finding-card"
                                  key={`${analysis.analysis_id}-${index}`}
                                >
                                  <div className="ai-finding-heading">
                                    <h4>{finding.title}</h4>
                                    <div className="investigation-badges">
                                      <SeverityBadge severity={finding.severity} />
                                      <span className={`ai-confidence ${finding.confidence}`}>
                                        {finding.confidence} confidence
                                      </span>
                                    </div>
                                  </div>
                                  <p>{finding.description}</p>
                                  <div className="ai-evidence-references">
                                    <strong>Evidence references</strong>
                                    <div className="id-list">
                                      {finding.evidence_references.map((reference, refIndex) => (
                                        <span
                                          className="id-chip mono"
                                          key={`${reference.evidence_type}-${reference.evidence_id}-${refIndex}`}
                                        >
                                          {reference.evidence_type}: {reference.evidence_id}
                                        </span>
                                      ))}
                                    </div>
                                  </div>
                                </article>
                              ))}
                            </div>
                          </section>

                          {analysis.result.uncertainties.length > 0 && (
                            <section className="ai-result-section">
                              <h3>Uncertainties</h3>
                              <ul className="ai-text-list">
                                {analysis.result.uncertainties.map((item, index) => (
                                  <li key={index}>{item}</li>
                                ))}
                              </ul>
                            </section>
                          )}

                          {analysis.result.recommended_steps.length > 0 && (
                            <section className="ai-result-section">
                              <h3>Recommended steps</h3>
                              <ol className="ai-text-list">
                                {analysis.result.recommended_steps.map((item, index) => (
                                  <li key={index}>{item}</li>
                                ))}
                              </ol>
                            </section>
                          )}
                        </>
                      )}
                    </article>
                  ))}
                </section>

                <section className="data-panel investigation-panel">
                  <div className="table-heading">
                    <div>
                      <h2>Correlated detections</h2>
                      <p>Detection records and their associated source evidence</p>
                    </div>
                    <span className="record-count">
                      {selectedIncidentDetail?.detections.length ?? 0} detections
                    </span>
                  </div>

                  {incidentDetailLoading && (
                    <p className="timeline-message">Loading incident evidence...</p>
                  )}
                  {incidentDetailError && (
                    <div className="data-error" role="alert">{incidentDetailError}</div>
                  )}

                  {selectedIncidentDetail?.detections.map((detection) => (
                    <article className="investigation-section" key={detection.detection_id}>
                      <div className="table-heading">
                        <div>
                          <button
                            className="incident-link"
                            onClick={() => handleSelectDetection(detection)}
                          >
                            {detection.title}
                          </button>
                          <p className="mono">{detection.detection_id}</p>
                        </div>
                        <SeverityBadge severity={detection.severity} />
                      </div>

                      <div className="incident-detail-grid">
                        <article className="detail-card">
                          <span>RULE ID</span>
                          <strong className="mono">{detection.rule_id}</strong>
                        </article>
                        <article className="detail-card">
                          <span>SOURCE HOST</span>
                          <strong>{detection.source_host || '—'}</strong>
                        </article>
                        <article className="detail-card">
                          <span>EVENT COUNT</span>
                          <strong>{detection.event_count}</strong>
                        </article>
                        <article className="detail-card">
                          <span>FIRST SEEN</span>
                          <strong>{formatDate(detection.first_seen)}</strong>
                        </article>
                      </div>

                      <h3>Associated source events ({detection.events.length})</h3>
                      {detection.events.length > 0 ? (
                        <div className="table-scroll">
                          <table>
                            <thead>
                              <tr>
                                <th>EVENT ID</th>
                                <th>SOURCE TYPE</th>
                                <th>HOST</th>
                                <th>SOURCE IP</th>
                                <th>USERNAME</th>
                                <th>SEVERITY</th>
                                <th>CATEGORY</th>
                                <th>ACTION</th>
                                <th>TIMESTAMP</th>
                              </tr>
                            </thead>
                            <tbody>
                              {detection.events.map((event) => (
                                <tr key={event.event_id}>
                                  <td>
                                    <button
                                      className="incident-link"
                                      onClick={() => handleSelectEvent(event)}
                                    >
                                      {event.event_id.slice(0, 16)}
                                    </button>
                                    <small className="mono">{event.content_hash.slice(0, 12)}</small>
                                  </td>
                                  <td>{event.source_type}</td>
                                  <td>{eventField(event, 'host', 'hostname', 'source_host')}</td>
                                  <td>{eventField(event, 'source_ip')}</td>
                                  <td>{eventField(event, 'username')}</td>
                                  <td><SeverityBadge severity={eventField(event, 'severity').toLowerCase()} /></td>
                                  <td>{eventField(event, 'event_category', 'category')}</td>
                                  <td>{eventField(event, 'event_action', 'action')}</td>
                                  <td>{formatDate(event.event_timestamp)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <p className="timeline-message">No source events linked to this detection.</p>
                      )}
                    </article>
                  ))}

                  {!incidentDetailLoading && !incidentDetailError &&
                    selectedIncidentDetail && !selectedIncidentDetail.detections.length && (
                      <p className="timeline-message">No detections linked to this incident.</p>
                    )}
                </section>

                <section className="data-panel timeline-panel">
                  <div className="table-heading">
                    <div>
                      <h2>Incident timeline</h2>
                      <p>Recorded incident activity and audit history</p>
                    </div>
                    <span className="record-count">
                      {selectedIncidentDetail?.timeline.length ?? 0} events
                    </span>
                  </div>

                  {incidentDetailLoading && (
                    <p className="timeline-message">Loading incident timeline...</p>
                  )}

                  {!incidentDetailLoading && !incidentDetailError &&
                    selectedIncidentDetail && !selectedIncidentDetail.timeline.length && (
                      <p className="timeline-message">No timeline events recorded for this incident yet.</p>
                    )}

                  {!!selectedIncidentDetail?.timeline.length && (
                    <div className="timeline-list">
                      {selectedIncidentDetail.timeline.map((event) => (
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
