export type AnalystRole = 'admin' | 'analyst' | 'read_only'

export type EventSeverity =
  | 'info'
  | 'low'
  | 'medium'
  | 'high'
  | 'critical'

export type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'resolved'

export interface Analyst {
  user_id: string
  username: string
  role: AnalystRole
  created_at: string
  last_login_at: string | null
}

export interface AnalystTokenResponse {
  access_token: string
  token_type: 'bearer'
  expires_at: string
  analyst: Analyst
}

export interface Detection {
  detection_id: string
  rule_id: string
  title: string
  description: string
  severity: EventSeverity
  source_host: string | null
  source_ip: string | null
  destination_ip: string | null
  username: string | null
  process_name: string | null
  event_category: string | null
  event_action: string | null
  first_seen: string
  last_seen: string
  event_count: number
  event_ids: string[]
  attributes: Record<string, unknown>
  created_at: string
}

export interface DetectionDetail extends Detection {
  events: EventRecord[]
}

export interface Incident {
  incident_id: string
  title: string
  description: string
  severity: EventSeverity
  source_host: string | null
  source_ip: string | null
  username: string | null
  correlation_basis: string
  first_seen: string
  last_seen: string
  detection_ids: string[]
  rule_ids: string[]
  event_ids: string[]
  status: IncidentStatus
  created_at: string
}

export interface IncidentAuditEvent {
  id: number
  incident_id: string
  event_type: string
  actor_type: 'system' | 'analyst'
  actor_id: string | null
  occurred_at: string
  details: Record<string, unknown>
}

export interface EventRecord {
  event_id: string
  source_id: string
  source_record_id: string
  source_type: string
  event_timestamp: string
  received_at: string
  raw_payload_format: string
  normalized_payload: Record<string, unknown>
  content_hash: string
  schema_version: string
}

export interface EventRecordDetail extends EventRecord {
  raw_payload: string
}
