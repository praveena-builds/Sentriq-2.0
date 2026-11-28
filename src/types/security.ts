export type UserRole = 'ADMIN' | 'SECURITY ANALYST' | 'VIEWER';

export interface User {
  id: number;
  username: string;
  email: string;
  role: UserRole;
  isActive: boolean;
  lastLogin: string;
}

export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type AttackCategory = 
  | 'SQL Injection'
  | 'Cross-Site Scripting (XSS)'
  | 'Brute Force'
  | 'Parameter Tampering'
  | 'Anomaly Detection'
  | 'Normal Request';

export type DetectionMethod = 'RULE_BASED' | 'ANOMALY_DETECTION' | 'HYBRID_ENGINE';

export type ActionTaken = 'MONITORED' | 'FLAGGED' | 'QUARANTINED' | 'BLOCKED';

export type EventStatus = 'DETECTED' | 'INVESTIGATING' | 'MITIGATED' | 'RESOLVED' | 'FALSE_POSITIVE';

export interface MatchedIndicator {
  type: string;
  label: string;
  matchedText: string;
  weight: number;
}

export interface AnomalyFlag {
  factor: string;
  detail: string;
  severityContrib: number;
}

export interface SecurityEvent {
  id: number;
  eventSource?: 'REAL_LOG' | 'SIMULATOR';
  timestamp: string;
  sourceIp: string;
  requestMethod: string;
  requestUrl: string;
  userAgent: string;
  attackType: AttackCategory;
  detectionMethod: DetectionMethod;
  riskScore: number;
  severity: SeverityLevel;
  actionTaken: ActionTaken;
  status: EventStatus;
  detectionReason: string;
  encryptedPayload: string;
  rawPayload: {
    method: string;
    url: string;
    parameters: string;
    userAgent: string;
    headers?: Record<string, string>;
    frequency: number;
    body?: string;
  };
  matchedIndicators: MatchedIndicator[];
  anomalyFlags: AnomalyFlag[];
  decryptedPlaintext?: string;
  fingerprintId?: string;
  fingerprintConfidence?: 'LOW' | 'MEDIUM' | 'HIGH';
  fingerprintSimilarity?: number;
  correlatedIpsCount?: number;
}

export interface BlockedIp {
  id: number;
  ipAddress: string;
  reason: string;
  riskScore: number;
  blockedAt: string;
  expiresAt: string;
  status: 'ACTIVE' | 'EXPIRED' | 'WHITELISTED';
  blockedBy: string;
}

export interface DetectionRule {
  id: number;
  name: string;
  attackType: AttackCategory;
  pattern: string;
  targetField: 'ALL' | 'URL' | 'PARAMETERS' | 'HEADERS' | 'BODY';
  description: string;
  severity: SeverityLevel;
  riskWeight: number;
  isActive: boolean;
  createdAt: string;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  username: string;
  action: string;
  target: string;
  ipAddress: string;
  details: string;
}

export interface SystemMetrics {
  totalRequests: number;
  detectedAttacks: number;
  blockedIpsCount: number;
  criticalEventsCount: number;
  currentRiskLevel: 'NORMAL (LOW)' | 'MODERATE (HIGH)' | 'ELEVATED (CRITICAL)';
  systemStatus: 'NOMINAL_MONITORING' | 'HEIGHTENED_ALERT' | 'ACTIVE_MITIGATION';
}

export interface RequestAnalysisInput {
  sourceIp: string;
  method: string;
  url: string;
  parameters: string;
  userAgent: string;
  headers?: Record<string, string>;
  frequency: number;
  body?: string;
}

export interface ApiSecurityAnalysisInput {
  endpoint: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  headers?: Record<string, string>;
  parameters?: string;
  body?: string;
  frequency?: number;
  sourceIp?: string;
}

export interface ApiSecurityAnalysisResult {
  eventId: number;
  endpoint: string;
  method: string;
  authStatus: string;
  attackType: AttackCategory;
  detectionMethod: DetectionMethod;
  riskScore: number;
  severity: SeverityLevel;
  actionTaken: ActionTaken;
  ipStatus: 'CLEAN' | 'BLOCKED' | 'QUARANTINED';
  sourceIp: string;
  ruleDetection: MatchedIndicator[];
  mlAnomaly: {
    isAnomaly: boolean;
    score: number;
    detectionMethod?: string;
  };
  anomalyFlags: AnomalyFlag[];
  detectionReason: string;
  mitigationApplied: boolean;
  cipherPreview: string;
  sanitizedHeaders?: Record<string, string>;
  sanitizedPayload?: string;
  event?: SecurityEvent;
}

export interface ClusterTimelineItem {
  event_id: number;
  timestamp: string;
  ip_address: string;
  method: string;
  endpoint_category: string;
  attack_type: string;
  risk_score: number;
  severity: string;
  similarity_to_cluster: number;
}

export interface ObservedIpDetail {
  ip_address: string;
  is_blocked: boolean;
  status: 'BLOCKED' | 'ACTIVE_TRAFFIC';
}

export interface FingerprintCluster {
  fingerprint_id: string;
  confidence_level: 'LOW' | 'MEDIUM' | 'HIGH';
  similarity_score: number;
  similarity_ratio: number;
  correlated_ips_count: number;
  observed_ips: string[];
  observed_ips_details?: ObservedIpDetail[];
  associated_event_ids: number[];
  total_events: number;
  attack_categories: string[];
  first_seen: string;
  last_seen: string;
  highest_risk: number;
  aggregate_risk: number;
  recommend_review: boolean;
  correlated_signals: string[];
  activity_timeline: ClusterTimelineItem[];
  representative_traits: {
    method: string;
    endpoint_category: string;
    user_agent_category: string;
    payload_syntax_mask: string;
    payload_token_shape: string;
    mutations: string[];
  };
}

export interface IntelligenceMetrics {
  total_fingerprints: number;
  multi_ip_campaigns: number;
  high_confidence_clusters: number;
  medium_confidence_clusters: number;
  pending_analyst_reviews: number;
  average_similarity_pct: number;
}

// ============================================================
// 1. EXPLAINABLE AI (XAI / SHAP)
// ============================================================

export interface FeatureContribution {
  feature: string;
  label: string;
  value: number;
  unit: string;
  description: string;
  shap_value: number;
  direction: 'RISK_INCREASING' | 'RISK_DECREASING';
  importance_pct: number;
}

export interface RuleExplanation {
  type: string;
  label: string;
  matched_pattern: string;
  weight: number;
  target_field: string;
  rule_severity: string;
}

export interface ExplainableAiData {
  explainer_engine: string;
  base_value: number;
  risk_score: number;
  severity: SeverityLevel;
  narrative_explanation: string;
  feature_contributions: FeatureContribution[];
  top_risk_contributors: FeatureContribution[];
  rule_explanations: RuleExplanation[];
  is_anomaly: boolean;
  ml_anomaly_score: number;
}

// ============================================================
// 2. ADAPTIVE THREAT RESPONSE
// ============================================================

export type ResponseLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface AdaptiveResponseAction {
  id: number;
  event_id?: number;
  timestamp: string;
  source_ip: string;
  risk_score: number;
  severity: SeverityLevel;
  attack_type: string;
  response_level: ResponseLevel;
  action_taken: string;
  action_description: string;
  reason: string;
  policy_applied: string;
  status: string;
  reviewed: boolean;
  reviewed_by?: string | null;
  review_notes?: string | null;
  review_disposition?: string;
}

export interface AdaptivePolicies {
  low_threshold: number;
  medium_threshold: number;
  high_threshold: number;
  critical_threshold: number;
  quarantine_duration_minutes: number;
  rate_limit_requests_per_minute: number;
  auto_quarantine_enabled: boolean;
}

// ============================================================
// 3. BEHAVIOURAL BASELINE LEARNING
// ============================================================

export interface DiurnalChartData {
  labels: string[];
  baseline_distribution: number[];
  observed_distribution: number[];
}

export interface BehavioralAlert {
  id: number;
  timestamp: string;
  source_ip: string;
  deviation_type: string;
  severity: SeverityLevel;
  deviation_score: number;
  details: string;
  disposition: string;
}

export interface BehavioralBaselineProfile {
  success: boolean;
  baseline: {
    mean_frequency_per_min: number;
    std_frequency_per_min: number;
    p95_frequency_per_min: number;
    mean_payload_size: number;
    std_payload_size: number;
    mean_query_entropy: number;
    std_query_entropy: number;
    method_distribution: Record<string, number>;
    hourly_diurnal_weights: number[];
    popular_endpoints: Record<string, number>;
    last_recalibrated: string;
    total_samples_learned: number;
  };
  current_deviation: {
    overall_deviation_score: number;
    status: string;
    primary_deviation_factor: string;
    summary: string;
    metrics: {
      current_rate_per_min: number;
      baseline_mean_rate: number;
      velocity_zscore: number;
      hourly_traffic_expected_pct: number;
      average_payload_bytes: number;
      average_query_entropy: number;
    };
  };
  diurnal_chart_data: DiurnalChartData;
  recent_alerts: BehavioralAlert[];
  total_monitored_samples: number;
}

// ============================================================
// 4. TAMPER-EVIDENT FORENSIC LOGS
// ============================================================

export interface ForensicChainBlock {
  index: number;
  record_id: number;
  timestamp: string;
  source_ip: string;
  attack_type: string;
  risk_score: number;
  action_taken: string;
  payload_hash: string;
  prev_hash: string;
  record_hash: string;
  status: 'VALID' | 'ANCHORED' | 'TAMPERED';
}

export interface ForensicVerificationResult {
  is_valid: boolean;
  chain_length: number;
  unbroken_blocks: number;
  compromised_index?: number | null;
  record_id?: number;
  error_type?: string;
  message: string;
  verified_at: string;
}

export interface ForensicChainSummary {
  success: boolean;
  total_blocks: number;
  head_hash: string;
  genesis_hash: string;
  verification_status: ForensicVerificationResult;
  blocks: ForensicChainBlock[];
  verification_history: ForensicVerificationResult[];
}

// ============================================================
// 5. ML MODEL DRIFT DETECTION
// ============================================================

export interface FeatureDriftMetric {
  feature: string;
  label: string;
  psi: number;
  status: 'STABLE' | 'MODERATE_DRIFT' | 'SIGNIFICANT_DRIFT';
  color: string;
  mean_observed: number;
  std_observed: number;
}

export interface ModelDriftStatus {
  success: boolean;
  overall_drift_status: 'STABLE' | 'MODERATE_DRIFT' | 'CRITICAL_DRIFT' | 'CALIBRATED';
  overall_psi: number;
  data_drift_detected: boolean;
  accuracy_drift_detected: boolean;
  retraining_recommended: boolean;
  recommendation: string;
  model_metadata: {
    model_type: string;
    trained_at: string;
    last_retrained_at: string;
    last_evaluated_at: string;
    training_samples: number;
    status: string;
    current_drift_state: string;
    drift_score_psi: number;
    retraining_recommended: boolean;
  };
  feature_drift_metrics: FeatureDriftMetric[];
  drift_alerts: any[];
  analyzed_samples: number;
}

// ============================================================
// 6. ATTACK RELATIONSHIP GRAPH
// ============================================================

export interface GraphNode {
  id: string;
  label: string;
  type: 'IP' | 'ENDPOINT' | 'ATTACK_TYPE' | 'CAMPAIGN';
  category: string;
  risk_score: number;
  severity: SeverityLevel;
  is_blocked?: boolean;
  event_count: number;
  color: string;
  size: number;
}

export interface GraphLink {
  source: string;
  target: string;
  relation: string;
  weight: number;
  risk_score: number;
}

export interface AttackGraphTopology {
  success: boolean;
  total_nodes: number;
  total_links: number;
  nodes: GraphNode[];
  links: GraphLink[];
  summary: {
    total_source_ips: number;
    total_endpoints: number;
    total_attack_types: number;
    high_risk_nodes: number;
    coordinated_campaigns: number;
  };
}

export interface NodeIncidentDetail {
  success: boolean;
  node_id: string;
  node_type: string;
  total_incidents: number;
  highest_risk: number;
  incidents: {
    id: number;
    timestamp: string;
    source_ip: string;
    request_url: string;
    attack_type: string;
    risk_score: number;
    severity: string;
    action_taken: string;
    detection_reason: string;
  }[];
}

// ============================================================
// 7. AUTOMATED SECURITY EVALUATION LAB
// ============================================================

export interface ConfigEvaluationResult {
  name: string;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  detection_latency_ms: number;
  response_latency_ms: number;
}

export interface SecurityEvaluationReport {
  success: boolean;
  dataset_name: string;
  executed_at: string;
  total_samples: number;
  benign_samples: number;
  attack_samples: number;
  configurations: {
    rule_based_only: ConfigEvaluationResult;
    isolation_forest_only: ConfigEvaluationResult;
    hybrid_engine: ConfigEvaluationResult;
  };
  detailed_samples: {
    id: number;
    category: string;
    url: string;
    is_actual_attack: boolean;
    rule_detected: boolean;
    ml_detected: boolean;
    hybrid_detected: boolean;
    hybrid_risk_score: number;
    hybrid_severity: string;
  }[];
  radar_chart_metrics: {
    labels: string[];
    datasets: {
      label: string;
      data: number[];
      color: string;
    }[];
  };
}

// ============================================================
// 8. ML-TO-RULE DISTILLATION ENGINE
// ============================================================

export interface DistilledRuleCondition {
  feature: string;
  operator: string;
  threshold: number;
  unit?: string;
  displayText?: string;
}

export interface RuleValidationMetrics {
  precision: number;
  recall: number;
  false_positive_rate: number;
  accuracy: number;
  f1_score: number;
  ml_fidelity: number;
  sample_size: number;
  true_positives?: number;
  false_positives?: number;
  true_negatives?: number;
  false_negatives?: number;
  verdict: 'VALIDATED_HIGH_ACCURACY' | 'BORDERLINE' | 'REJECTED_HIGH_FPR' | 'UNTESTED';
  last_validated: string;
}

export interface DistilledRule {
  id: string;
  name: string;
  attack_type: string;
  category_support: 'HIGH_CONFIDENCE' | 'MODERATE_CONFIDENCE' | 'LOW_CONFIDENCE' | 'INSUFFICIENT_TELEMETRY';
  category_description?: string;
  conditions: DistilledRuleCondition[];
  rule_syntax: string;
  confidence: number;
  supporting_samples: number;
  surrogate_fidelity: number;
  pattern: string;
  target_field: string;
  severity: SeverityLevel;
  risk_weight: number;
  status: 'CANDIDATE' | 'VALIDATED' | 'APPROVED' | 'REJECTED' | 'ACTIVE' | 'INACTIVE';
  is_distilled: boolean;
  is_active: boolean;
  approved_by?: string | null;
  approved_at?: string | null;
  rejection_reason?: string;
  created_at: string;
  validation_metrics?: RuleValidationMetrics | null;
}

export interface DistillationStatusData {
  status: string;
  model_type: string;
  surrogate_model: string;
  total_candidates: number;
  validated_count: number;
  approved_count: number;
  active_count: number;
  average_fidelity: number;
  supported_categories: {
    category: string;
    support_level: string;
    features_used: string[];
    description: string;
    rule_count: number;
  }[];
  active_rules: {
    id: string;
    name: string;
    attack_type: string;
    severity: string;
    risk_weight: number;
  }[];
}

// ============================================================
// 8. GRAPH-BASED MULTI-STAGE ATTACK RECONSTRUCTION
// ============================================================

export type ReconstructionAttackStage =
  | 'INITIAL_ACCESS'
  | 'RECONNAISSANCE'
  | 'AUTHENTICATION_ABUSE'
  | 'PRIVILEGE_ESCALATION'
  | 'SENSITIVE_RESOURCE_ACCESS'
  | 'DATA_EXFILTRATION'
  | 'UNKNOWN';

export type ReconstructionClassification =
  | 'OBSERVED'
  | 'CORRELATED'
  | 'INFERRED'
  | 'CONFIRMED_OUTCOME'
  | 'UNKNOWN_ACTIVITY';

export interface ReconstructionNode {
  id: string;
  label: string;
  node_type: string;
  stage: ReconstructionAttackStage;
  stage_display: string;
  stage_order: number;
  classification: ReconstructionClassification;
  risk_score: number;
  severity: SeverityLevel;
  timestamp: string;
  event_id?: number | null;
  properties: Record<string, any>;
}

export interface ReconstructionEdge {
  source: string;
  target: string;
  relationship_type: string;
  confidence_score: number;
  evidence: {
    delta_seconds?: number;
    components?: Record<string, number>;
    traceable_evidence?: string[];
    [key: string]: any;
  };
  timestamp: string;
  explanation: string;
  properties?: Record<string, any>;
}

export interface ReconstructionPath {
  path_id: string;
  node_ids: string[];
  event_ids: number[];
  stages: ReconstructionAttackStage[];
  start_time: string;
  end_time: string;
  duration_seconds: number;
  average_confidence: number;
  max_risk_score: number;
  has_inferred_stages: boolean;
  is_multi_ip: boolean;
  involved_ips: string[];
  explanation: string;
}

export interface ReconstructionCampaign {
  campaign_id: string;
  title: string;
  stage_progression: string[];
  source_ips: string[];
  targeted_endpoints: string[];
  event_ids: number[];
  nodes_count: number;
  edges_count: number;
  first_seen: string;
  last_seen: string;
  severity: SeverityLevel;
  confidence_score: number;
  classification: string;
  attack_paths: ReconstructionPath[];
  summary: {
    event_count: number;
    unique_stages: number;
    max_risk_score: number;
    duration_seconds: number;
  };
  cross_ip_evidence?: {
    is_multi_ip: boolean;
    ip_count: number;
    participating_ips: string[];
    shared_fingerprints: string[];
    corroboration: string;
  } | null;
}

export interface ReconstructionTimelineItem {
  event_id: number;
  timestamp: string;
  timestamp_epoch: number;
  stage: ReconstructionAttackStage;
  stage_display: string;
  classification: ReconstructionClassification;
  attack_type: string;
  source_ip: string;
  endpoint: string;
  risk_score: number;
  severity: SeverityLevel;
  action_taken: string;
  detection_reason: string;
  campaign_id?: string;
  campaign_title?: string;
  fingerprint_id?: string;
}

export interface ReconstructionSummary {
  total_analyzed_events: number;
  total_reconstructed_campaigns: number;
  multi_ip_campaigns_count: number;
  critical_campaigns_count: number;
  attack_paths_count: number;
  graph_nodes_count: number;
  graph_edges_count: number;
  unique_source_ips: number;
  unique_targeted_endpoints: number;
  attack_stages_represented: string[];
  stage_coverage_percentage: number;
  average_path_confidence: number;
}

export interface ReconstructionData {
  success: boolean;
  summary: ReconstructionSummary;
  campaigns: ReconstructionCampaign[];
  graph: {
    total_nodes: number;
    total_edges: number;
    nodes: ReconstructionNode[];
    edges: ReconstructionEdge[];
    networkx_available: boolean;
  };
  timeline: ReconstructionTimelineItem[];
  events: any[];
}




