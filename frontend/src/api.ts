import type {
  Analyst,
  AnalystTokenResponse,
  Connector,
  ConnectorCreate,
  ConnectorRuntime,
  ConnectorUpdate,
  Detection,
  DetectionDetail,
  DetectionRule,
  EventSeverity,
  EventRecord,
  EventRecordDetail,
  Incident,
  IncidentDetail,
  IncidentStatistics,
  IncidentStatus,
  AIAnalysisRecord,
} from './types'

const API_BASE = '/api/v1'
const TOKEN_KEY = 'phylon_access_token'

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

function storeToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token)
}

function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY)
}

async function request<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const token = getStoredToken()
  const headers = new Headers(options.headers)

  headers.set('Accept', 'application/json')

  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  })

  if (!response.ok) {
    let message = `Request failed (${response.status})`

    try {
      const body = await response.json() as { detail?: string }
      if (body.detail) message = body.detail
    } catch {
      // Keep the HTTP status message when the response is not JSON.
    }

    if (response.status === 401) {
      clearToken()
    }

    throw new Error(message)
  }

  if (response.status === 204) {
    return undefined as T
  }

  return response.json() as Promise<T>
}

export async function login(
  username: string,
  password: string,
): Promise<AnalystTokenResponse> {
  const result = await request<AnalystTokenResponse>('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  })

  storeToken(result.access_token)
  return result
}

export async function getCurrentAnalyst(): Promise<Analyst> {
  return request<Analyst>('/auth/me')
}

export async function logout(): Promise<void> {
  try {
    await request<{ message: string }>('/auth/logout', {
      method: 'POST',
    })
  } finally {
    clearToken()
  }
}

export function getDetections(filters: {
  limit?: number
  offset?: number
  severity?: EventSeverity
} = {}): Promise<Detection[]> {
  const params = new URLSearchParams()

  if (filters.limit !== undefined) params.set('limit', String(filters.limit))
  if (filters.offset !== undefined) params.set('offset', String(filters.offset))
  if (filters.severity) params.set('severity', filters.severity)

  const query = params.toString()
  return request<Detection[]>(`/detections${query ? `?${query}` : ''}`)
}

export function getDetectionDetail(
  detectionId: string,
): Promise<DetectionDetail> {
  return request<DetectionDetail>(
    `/detections/${encodeURIComponent(detectionId)}`,
  )
}

export function getIncidentStatistics(): Promise<IncidentStatistics> {
  return request<IncidentStatistics>('/incidents/statistics')
}

export function getIncidents(filters: {
  limit?: number
  offset?: number
  severity?: EventSeverity
  status?: IncidentStatus
} = {}): Promise<Incident[]> {
  const params = new URLSearchParams()

  if (filters.limit !== undefined) params.set('limit', String(filters.limit))
  if (filters.offset !== undefined) params.set('offset', String(filters.offset))
  if (filters.severity) params.set('severity', filters.severity)
  if (filters.status) params.set('status', filters.status)

  const query = params.toString()
  return request<Incident[]>(`/incidents${query ? `?${query}` : ''}`)
}

export function getIncidentDetail(
  incidentId: string,
): Promise<IncidentDetail> {
  return request<IncidentDetail>(
    `/incidents/${encodeURIComponent(incidentId)}`,
  )
}

export function getEvents(filters: {
  limit?: number
  offset?: number
  search?: string
  source_type?: string
  severity?: string
} = {}): Promise<EventRecord[]> {
  const params = new URLSearchParams()

  if (filters.limit !== undefined) params.set('limit', String(filters.limit))
  if (filters.offset !== undefined) params.set('offset', String(filters.offset))
  if (filters.search?.trim()) params.set('search', filters.search.trim())
  if (filters.source_type?.trim()) {
    params.set('source_type', filters.source_type.trim())
  }
  if (filters.severity?.trim()) {
    params.set('severity', filters.severity.trim().toLowerCase())
  }

  const query = params.toString()
  return request<EventRecord[]>(`/events${query ? `?${query}` : ''}`)
}


export function getEventCount(filters: {
  search?: string
  source_type?: string
  severity?: string
} = {}): Promise<{ total: number }> {
  const params = new URLSearchParams()

  if (filters.search?.trim()) params.set('search', filters.search.trim())
  if (filters.source_type?.trim()) {
    params.set('source_type', filters.source_type.trim())
  }
  if (filters.severity?.trim()) {
    params.set('severity', filters.severity.trim().toLowerCase())
  }

  const query = params.toString()
  return request<{ total: number }>(`/events/count${query ? `?${query}` : ''}`)
}

export function getEventSourceTypes(): Promise<string[]> {
  return request<string[]>('/events/source-types')
}


export async function exportEvents(filters: {
  search?: string
  source_type?: string
  severity?: string
} = {}): Promise<void> {
  const params = new URLSearchParams()

  if (filters.search?.trim()) params.set('search', filters.search.trim())
  if (filters.source_type?.trim()) {
    params.set('source_type', filters.source_type.trim())
  }
  if (filters.severity?.trim()) {
    params.set('severity', filters.severity.trim().toLowerCase())
  }

  const query = params.toString()
  const token = getStoredToken()
  const headers = new Headers({ Accept: 'text/csv' })

  if (token) headers.set('Authorization', `Bearer ${token}`)

  const response = await fetch(
    `${API_BASE}/events/export${query ? `?${query}` : ''}`,
    { headers },
  )

  if (!response.ok) {
    let message = `Export failed (${response.status})`

    try {
      const body = await response.json() as { detail?: string }
      if (body.detail) message = body.detail
    } catch {
      // Keep the HTTP status message when the response is not JSON.
    }

    if (response.status === 401) clearToken()
    throw new Error(message)
  }

  const blob = await response.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')

  link.href = url
  link.download = 'phylon-events.csv'
  document.body.appendChild(link)
  link.click()
  link.remove()

  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function getEventDetail(eventId: string): Promise<EventRecordDetail> {
  return request<EventRecordDetail>(
    `/events/${encodeURIComponent(eventId)}`,
  )
}

export function getHealth(): Promise<{ status: string }> {
  return fetch('/health').then(async (response) => {
    if (!response.ok) {
      throw new Error(`Health check failed (${response.status})`)
    }
    return response.json() as Promise<{ status: string }>
  })
}


export function getDetectionRules(): Promise<DetectionRule[]> {
  return request<DetectionRule[]>('/detection-rules')
}

export interface DetectionRuleUpdate {
  enabled?: boolean
  threshold?: number | null
  window_seconds?: number | null
}

export function updateDetectionRule(
  ruleId: string,
  update: DetectionRuleUpdate,
): Promise<DetectionRule> {
  return request<DetectionRule>(
    `/admin/detection-rules/${encodeURIComponent(ruleId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(update),
    },
  )
}


export function getConnectors(filters: {
  limit?: number
  offset?: number
} = {}): Promise<Connector[]> {
  const params = new URLSearchParams()

  if (filters.limit !== undefined) params.set('limit', String(filters.limit))
  if (filters.offset !== undefined) params.set('offset', String(filters.offset))

  const query = params.toString()
  return request<Connector[]>(`/connectors${query ? `?${query}` : ''}`)
}

export function getConnectorRuntime(
  connectorId: string,
): Promise<ConnectorRuntime> {
  return request<ConnectorRuntime>(
    `/connectors/${encodeURIComponent(connectorId)}/runtime`,
  )
}

export function createConnector(
  connector: ConnectorCreate,
): Promise<Connector> {
  return request<Connector>('/admin/connectors', {
    method: 'POST',
    body: JSON.stringify(connector),
  })
}

export function updateConnector(
  connectorId: string,
  update: ConnectorUpdate,
): Promise<Connector> {
  return request<Connector>(
    `/admin/connectors/${encodeURIComponent(connectorId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(update),
    },
  )
}


export function getIncidentAIAnalyses(
  incidentId: string,
): Promise<AIAnalysisRecord[]> {
  return request<AIAnalysisRecord[]>(
    `/incidents/${encodeURIComponent(incidentId)}/ai-analysis`,
  )
}

export function requestIncidentAIAnalysis(
  incidentId: string,
): Promise<AIAnalysisRecord> {
  return request<AIAnalysisRecord>(
    `/incidents/${encodeURIComponent(incidentId)}/ai-analysis`,
    { method: 'POST' },
  )
}
