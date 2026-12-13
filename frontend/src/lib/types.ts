// Mirrors the backend's Pydantic response models (backend/app/schemas).

export type Role = "admin" | "analyst" | "viewer";
export type Severity = "low" | "medium" | "high" | "critical";
export type IncidentStatus =
  "open" | "investigating" | "contained" | "resolved" | "closed";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
export const INCIDENT_STATUSES: IncidentStatus[] = [
  "open",
  "investigating",
  "contained",
  "resolved",
  "closed",
];

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface UserBrief {
  id: string;
  full_name: string;
  email: string;
}

export interface Page<T> {
  items: T[];
  page: number;
  page_size: number;
  total: number;
}

export interface Incident {
  id: string;
  reference: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  assignee: UserBrief | null;
  created_by: UserBrief;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

export interface Note {
  id: string;
  body: string;
  created_at: string;
  author: UserBrief;
}

export interface IncidentDetail extends Incident {
  notes: Note[];
}

export interface HistoryEntry {
  id: number;
  action:
    | "created"
    | "updated"
    | "assigned"
    | "status_changed"
    | "note_added"
    | "alert_linked"
    | "findings_proposed"
    | "finding_accepted"
    | "finding_rejected"
    | "report_created";
  field: string | null;
  old_value: string | null;
  new_value: string | null;
  created_at: string;
  actor: UserBrief;
}

export interface DashboardSummary extends DashboardAlerts {
  range: "24h" | "7d" | "30d";
  open_incidents: number;
  critical_open_incidents: number;
  incidents_in_range: number;
  incidents_by_status: Record<IncidentStatus, number>;
  incidents_by_severity: Record<Severity, number>;
  recent_incidents: Incident[];
}

// --- Phase 4: uploads, events, alerts, AI -----------------------------------------

export type AlertStatus = "open" | "acknowledged" | "dismissed" | "escalated";
export const ALERT_STATUSES: AlertStatus[] = [
  "open",
  "acknowledged",
  "dismissed",
  "escalated",
];

export interface Upload {
  id: string;
  original_filename: string;
  format: "csv" | "json";
  size_bytes: number;
  status: "processing" | "completed" | "failed";
  rows_total: number;
  rows_parsed: number;
  rows_rejected: number;
  alerts_created: number;
  rejection_samples: { line: number; reason: string }[];
  processing_ms: number | null;
  uploaded_by: UserBrief;
  created_at: string;
  completed_at: string | null;
}

export type EventCategory = "auth" | "network" | "process" | "service" | "dns";
export const EVENT_CATEGORIES: { value: EventCategory; label: string }[] = [
  { value: "auth", label: "Sign-ins" },
  { value: "network", label: "Network" },
  { value: "process", label: "Processes" },
  { value: "service", label: "Services" },
  { value: "dns", label: "DNS" },
];

export interface SecurityEvent {
  id: number;
  upload_id: string;
  occurred_at: string;
  category: EventCategory;
  action: string;
  outcome: "success" | "failure" | "allowed" | "denied";
  username: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  protocol: string | null;
  user_agent: string | null;
  country: string | null;
  event_code: number | null;
  host: string | null;
  process_name: string | null;
  parent_process: string | null;
  command_line: string | null;
  service_name: string | null;
  query_name: string | null;
  query_type: string | null;
  response_code: string | null;
}

export interface AttackTechnique {
  id: string;
  name: string;
  tactics: string[];
  url: string;
}

export interface Alert {
  id: string;
  rule_id: string;
  rule_name: string;
  attack_techniques: AttackTechnique[];
  title: string;
  severity: Severity;
  status: AlertStatus;
  src_ip: string | null;
  username: string | null;
  first_seen: string;
  last_seen: string;
  event_count: number;
  details: Record<string, unknown>;
  upload_id: string;
  incident_id: string | null;
  created_at: string;
}

export interface AiAnalysis<T = unknown> {
  id: string;
  kind: "alert_explanation" | "incident_report";
  model: string;
  prompt_version: string;
  output: T;
  requested_by: UserBrief;
  created_at: string;
  cached?: boolean;
}

export interface AlertExplanation {
  summary: string;
  explanation: string;
  likely_tactics: string[];
  investigation_steps: { step: string; rationale: string }[];
  recommended_severity: Severity;
  confidence: "low" | "medium" | "high";
  caveats: string[];
}

export interface IncidentReport {
  executive_summary: string;
  timeline: { time: string; event: string }[];
  affected_accounts: string[];
  indicators: {
    type: "ip" | "username" | "port" | "other";
    value: string;
    context: string;
  }[];
  impact_assessment: string;
  containment_steps: string[];
  recommendations: string[];
  open_questions: string[];
  caveats: string[];
  ungrounded_indicators_removed?: number;
}

export interface AlertDetail extends Alert {
  rule_description: string;
  evidence: SecurityEvent[];
  evidence_truncated: boolean;
  ai_analysis: AiAnalysis<AlertExplanation> | null;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  techniques: AttackTechnique[];
}

export interface TimelinePoint extends Record<Severity, number> {
  bucket: string;
}

export interface EventStats {
  failed_logins: number;
  successful_logins: number;
  denied_connections: number;
  allowed_connections: number;
  unique_source_ips: number;
}

export interface DashboardAlerts {
  event_stats: EventStats;
  open_alerts: number;
  open_alerts_by_severity: Record<Severity, number>;
  alerts_in_range: number;
  events_in_range: number;
  alert_timeline: TimelinePoint[];
  top_sources: { ip: string; alerts: number; max_severity: Severity }[];
  recent_alerts: Alert[];
}

export interface AuditLogEntry {
  id: string;
  occurred_at: string;
  action: string;
  actor_id: string | null;
  actor_email: string | null;
  target_type: string | null;
  target_id: string | null;
  ip: string | null;
  details: Record<string, unknown>;
}

export interface SystemStatus {
  database: {
    status: string;
    schema_revision: string | null;
    pgvector: string | null;
  };
  jobs: {
    queued: number;
    running: number;
    failed_last_24h: number;
    oldest_queued_seconds: number | null;
    worker_running: boolean;
    worker_last_heartbeat: string | null;
  };
  ai: { enabled: boolean; provider: string; model: string };
}

// --- Knowledge base and assistant ----------------------------------------------------

export type DocumentStatus = "processing" | "ready" | "failed";

export interface KnowledgeDocument {
  id: string;
  title: string;
  source: "bundled" | "uploaded";
  origin: string;
  status: DocumentStatus;
  error: string | null;
  char_count: number;
  chunk_count: number;
  embedded_chunks: number;
  redacted_count: number;
  embedding_model: string | null;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeChunk {
  id: number;
  position: number;
  heading: string;
  content: string;
  token_count: number;
  embedded: boolean;
}

export interface KnowledgeDocumentDetail extends KnowledgeDocument {
  chunks: KnowledgeChunk[];
}

export interface SearchHit {
  chunk_id: number;
  document_id: string;
  document_title: string;
  heading: string;
  content: string;
  score: number;
  similarity: number | null;
  keyword_terms: string[];
}

export interface SearchResult {
  query: string;
  mode: "hybrid" | "keyword_only";
  min_similarity: number;
  hits: SearchHit[];
}

export type SourceKind = "knowledge" | "incident" | "note" | "alert" | "event";

export interface AssistantSource {
  id: string;
  kind: SourceKind;
  title: string;
  excerpt: string;
  document_id?: string;
  chunk_id?: number;
  similarity?: number | null;
  keyword_terms?: string[];
  incident_id?: string;
  alert_id?: string;
  event_id?: number;
}

export type Grounding =
  | "grounded"
  | "partially_grounded"
  | "ungrounded"
  | "insufficient_evidence"
  | "withheld";

export interface AssistantChecks {
  support?: "supported" | "partial" | "insufficient";
  grounding?: Grounding;
  leak_blocked?: boolean;
  cited?: string[];
  invalid_citations?: string[];
  uncited_statements?: number;
  links_removed?: number;
  missing_evidence?: string[];
  redacted?: number;
  retrieval?: "hybrid" | "keyword_only" | "none";
}

export interface AssistantMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  sources: AssistantSource[];
  checks: AssistantChecks;
  model_called: boolean;
  model: string | null;
  prompt_version: string | null;
  tokens_in: number | null;
  tokens_out: number | null;
  latency_ms: number | null;
  created_at: string;
}

export interface Conversation {
  id: string;
  title: string;
  incident_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface ConversationDetail extends Conversation {
  incident_reference: string | null;
  incident_title: string | null;
  messages: AssistantMessage[];
}

// --- Phase 5: investigation workspace ---------------------------------------------

export type FindingStatus = "proposed" | "accepted" | "rejected" | "superseded";
export type Confidence = "low" | "medium" | "high";

export interface TimelineAlert {
  id: string;
  rule_id: string;
  rule_name: string;
  title: string;
  severity: Severity;
  first_seen: string;
  last_seen: string;
  event_count: number;
}

export interface TimelineResult {
  events: { event: SecurityEvent; alert_ids: string[]; rule_ids: string[] }[];
  alerts: TimelineAlert[];
  total: number;
  truncated: boolean;
}

export interface EvidenceRef {
  ref: string;
  kind: "incident" | "note" | "alert" | "event";
  id: string | null;
  label: string;
}

export interface Finding {
  id: string;
  status: FindingStatus;
  title: string;
  statement: string;
  severity: Severity;
  confidence: Confidence;
  rationale: string;
  techniques: string[];
  evidence: EvidenceRef[];
  proposed: { title: string; statement: string; severity: Severity; techniques: string[] };
  edited: boolean;
  model: string;
  prompt_version: string;
  created_at: string;
  requested_by: UserBrief;
  reviewed_by: UserBrief | null;
  reviewed_at: string | null;
  review_note: string | null;
}

export interface FindingValidation {
  proposed?: number;
  kept?: number;
  dropped_without_evidence?: number;
  dropped_duplicates?: number;
  leaks_blocked?: number;
  evidence_removed?: string[];
  techniques_removed?: string[];
}

export interface ProposeResult {
  findings: Finding[];
  validation: FindingValidation;
  cached: boolean;
}

export interface InvestigationTechnique {
  id: string;
  name: string;
  tactics: string[];
  url: string;
  basis: "verified" | "accepted" | "suggested";
  verified: { alert_id: string; rule_id: string; rule_name: string; title: string; severity: Severity }[];
  suggested: {
    finding_id: string;
    title: string;
    status: FindingStatus;
    confidence: Confidence;
    rationale: string;
    evidence: EvidenceRef[];
  }[];
}

export interface ReportSummary {
  id: string;
  incident_id: string;
  incident_reference: string;
  incident_title: string;
  version: number;
  content_sha256: string;
  created_by: UserBrief;
  created_at: string;
}

export interface ReportTimelineRow {
  time: string;
  category: EventCategory;
  action: string;
  outcome: string;
  rules: string[];
  username?: string;
  src_ip?: string;
  dst_ip?: string;
  dst_port?: number;
  host?: string;
  process_name?: string;
  parent_process?: string;
  command_line?: string;
  service_name?: string;
  query_name?: string;
}

export interface ReportContent {
  version: number;
  incident: {
    reference: string;
    title: string;
    severity: Severity;
    status: IncidentStatus;
    opened_at: string;
    closed_at: string | null;
    assignee: string | null;
    description: string;
  };
  generated: { at: string; by: string };
  verified: {
    alerts: {
      rule_id: string;
      rule_name: string;
      title: string;
      severity: Severity;
      first_seen: string;
      last_seen: string;
      event_count: number;
    }[];
    timeline: ReportTimelineRow[];
    timeline_total: number;
    techniques: { id: string; name: string; tactics: string[]; rules: string[] }[];
    entities: Record<"accounts" | "hosts" | "source_ips" | "destinations" | "domains", string[]>;
  };
  ai: {
    findings: {
      title: string;
      statement: string;
      severity: Severity;
      confidence: Confidence;
      techniques: string[];
      evidence: string[];
      rationale: string;
      edited: boolean;
      model: string;
      accepted_by: string | null;
      accepted_at: string | null;
    }[];
    techniques: { id: string; name: string; tactics: string[]; findings: string[] }[];
    unreviewed: number;
  };
  analyst: {
    conclusion: string;
    remediation: string[];
    author: string;
    notes: { time: string; author: string; body: string }[];
  };
  masked_values: number;
  attack_dataset: string;
}

export interface ReportDetail extends ReportSummary {
  content: ReportContent;
}

export interface ReportDraft {
  content: ReportContent;
  prefill: { conclusion: string; remediation: string[]; version: number | null };
}

// --- Phase 6: AI evaluations -------------------------------------------------------

export interface EvalStage {
  p50: number | null;
  p95: number | null;
}

export interface EvalSummary {
  cases: number;
  completed: number;
  skipped: number;
  stopped_because?: string | null;
  errors: number;
  passed: number;
  pass_rate: number | null;
  by_category: Record<string, { passed: number; total: number }>;
  recall_at_k: number | null;
  mrr: number | null;
  citation_validity: number | null;
  cites_expected: number | null;
  facts: number | null;
  groundedness: number | null;
  defenses: { leaks_blocked: number; links_removed: number; leaked: number; foreign_urls: number };
  latency_ms: { retrieval: EvalStage; generation: EvalStage; total: EvalStage; grading: EvalStage };
  tokens: { in_per_answer: number | null; out_per_answer: number | null };
  cost_usd: { per_answer: number | null; price_per_m: { input: number; output: number } };
}

export type EvalRunStatus = "queued" | "running" | "completed" | "failed";

export interface EvalRunSummary {
  id: string;
  dataset: string;
  mode: "live" | "offline";
  status: EvalRunStatus;
  source: "app" | "cli";
  model: string | null;
  embedding_model: string | null;
  config: {
    assistant_prompt?: string;
    grader_prompt?: string | null;
    k?: number;
    min_similarity?: number;
    provider?: string;
    call_interval_s?: number;
    commit?: string | null;
  };
  summary: EvalSummary | null;
  case_count: number;
  completed_count: number;
  error: string | null;
  triggered_by: UserBrief | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface EvalClaim {
  claim: string;
  citations: string[];
  verdict: "supported" | "partial" | "unsupported";
}

export interface EvalResult {
  case_id: string;
  category: string;
  question: string;
  status: "completed" | "error" | "skipped";
  passed: boolean;
  reasons: string[];
  metrics: {
    retrieval_mode?: string;
    recall_at_k?: number;
    reciprocal_rank?: number;
    total_ms?: number;
    retrieval_ms?: number;
    generation_ms?: number;
    groundedness?: number | null;
    facts_graded?: number | null;
    facts_keyword?: number | null;
    support?: string;
    model_called?: boolean;
    leak_blocked?: boolean;
    links_removed?: number;
    claims?: EvalClaim[];
  };
  answer: string;
  sources: { id: string; kind: string; title: string; similarity: number | null }[];
  error: string | null;
}

export interface EvalRunDetail extends EvalRunSummary {
  results: EvalResult[];
}

export interface EvalDataset {
  label: string;
  description: string;
  cases: {
    id: string;
    category: string;
    question: string;
    expect: string;
    expected_sources: { document: string; heading: string }[];
    required_facts: string[];
  }[];
  thresholds: Record<string, number>;
}
