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

export interface IncidentDetail {
  incident: Incident
  detections: DetectionDetail[]
  timeline: IncidentAuditEvent[]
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

export interface DetectionRule {
  rule_id: string
  name: string
  description: string
  data_source: string
  default_enabled: boolean
  enabled: boolean
  default_threshold: number | null
  default_window_seconds: number | null
  threshold: number | null
  window_seconds: number | null
}


export type ConnectorType = 'wazuh_jsonl'

export type ConnectorRuntimeState =
  | 'starting'
  | 'running'
  | 'degraded'
  | 'failed'
  | 'stopped'
  | 'not_running'

export interface WazuhJSONLConfiguration {
  jsonl_path: string
  manager_name: string | null
}

export interface Connector {
  connector_id: string
  name: string
  connector_type: ConnectorType
  enabled: boolean
  configuration: WazuhJSONLConfiguration
  created_at: string
  updated_at: string
}

export interface ConnectorRuntime {
  connector_id: string
  name: string
  status: ConnectorRuntimeState
  last_run_at: string | null
  last_success_at: string | null
  consecutive_failures: number
}

export interface ConnectorCreate {
  name: string
  connector_type: ConnectorType
  enabled: boolean
  configuration: WazuhJSONLConfiguration
}

export interface ConnectorUpdate {
  name?: string
  enabled?: boolean
  configuration?: WazuhJSONLConfiguration
}

export interface IncidentStatistics {
  total: number
  statuses: {
    open: number
    investigating: number
    resolved: number
  }
  severity: {
    info: number
    low: number
    medium: number
    high: number
    critical: number
  }
}


export interface AIEvidenceReference {
  evidence_type: 'event' | 'detection'
  evidence_id: string
}

export interface AIFinding {
  title: string
  description: string
  severity: EventSeverity
  confidence: 'low' | 'medium' | 'high'
  evidence_references: AIEvidenceReference[]
}

export interface AIAnalysisResult {
  summary: string
  findings: AIFinding[]
  uncertainties: string[]
  recommended_steps: string[]
}

export interface AIAnalysisRecord {
  analysis_id: string
  incident_id: string
  provider: string
  model: string
  prompt_version: string
  evidence_snapshot_version: string
  evidence_snapshot_hash: string
  status: 'succeeded' | 'failed'
  failure_code: string | null
  result: AIAnalysisResult | null
  created_at: string
}
