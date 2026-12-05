import type {
  Analyst,
  AnalystTokenResponse,
  Detection,
  DetectionDetail,
  EventSeverity,
  EventRecord,
  EventRecordDetail,
  Incident,
  IncidentAuditEvent,
  IncidentStatus,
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

export function getIncidentTimeline(
  incidentId: string,
): Promise<IncidentAuditEvent[]> {
  return request<IncidentAuditEvent[]>(
    `/incidents/${encodeURIComponent(incidentId)}/timeline`,
  )
}

export function getEvents(filters: {
  limit?: number
  offset?: number
  search?: string
  source_type?: string
} = {}): Promise<EventRecord[]> {
  const params = new URLSearchParams()

  if (filters.limit !== undefined) params.set('limit', String(filters.limit))
  if (filters.offset !== undefined) params.set('offset', String(filters.offset))
  if (filters.search?.trim()) params.set('search', filters.search.trim())
  if (filters.source_type?.trim()) {
    params.set('source_type', filters.source_type.trim())
  }

  const query = params.toString()
  return request<EventRecord[]>(`/events${query ? `?${query}` : ''}`)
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
