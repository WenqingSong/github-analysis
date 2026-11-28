export type Category = 'COMPLETENESS' | 'PLATFORM' | 'PORTABILITY' | 'SECURITY';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type Confidence = 'HIGH' | 'MEDIUM' | 'LOW';
export type Readiness = 'READY' | 'MOSTLY_READY' | 'NEEDS_REMEDIATION' | 'NOT_READY' | 'UNKNOWN';
export type CoverageStatus = 'COMPLETE' | 'PARTIAL' | 'FAILED';
export type EngineStatus = 'OK' | 'DEGRADED' | 'FAILED' | 'UNAVAILABLE' | 'SKIPPED';
export type RuleStatus = 'PASS' | 'FAIL' | 'NOT_APPLICABLE' | 'NOT_EVALUATED';
export type AiMode = 'disabled' | 'mock' | 'real';
export type AiStatus = 'NOT_REQUESTED' | 'NOT_CONFIGURED' | 'GENERATING' | 'COMPLETED' | 'FAILED';
export type ScanStage = 'QUEUED' | 'FETCHING' | 'INDEXING' | 'SCANNING' | 'SCORING' | 'GENERATING_REPORT';
export type ScanStatus = ScanStage | 'COMPLETED' | 'PARTIAL' | 'FAILED' | 'CANCELLED';
export type View = 'overview' | 'findings' | 'score' | 'ai';

export interface Evidence {
  file_path: string | null;
  start_line: number | null;
  end_line: number | null;
  snippet: string | null;
  redacted: true;
  source_url: string | null;
}

export interface Finding {
  id: string;
  rule_id: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  title: string;
  description: string;
  evidence: Evidence[];
  remediation: string | null;
  sources: ('GITLEAKS' | 'CUSTOM_RULE' | 'BUILTIN_RULE' | 'HEURISTIC')[];
  occurrence_count: number;
}

export interface Coverage {
  status: CoverageStatus;
  total_files: number;
  eligible_files: number;
  scanned_files: number;
  excluded_files: number;
  unscanned_files: number;
  coverage_ratio: number;
  skipped_reasons: Record<string, number>;
  limitations: string[];
  engine_statuses: Record<string, EngineStatus>;
}
export interface Dimension {
  category: Category;
  applicable: boolean;
  weight: number;
  effective_weight: number;
  deduction: number;
  score: number | null;
}
export interface Deduction {
  rule_id: string;
  rule_family: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  occurrence_count: number;
  unit_deduction: number;
  raw_deduction: number;
  applied_deduction: number;
  capped: boolean;
  finding_ids: string[];
}
export interface Score {
  raw_score: number | null;
  final_score: number | null;
  readiness_level: Readiness;
  security_gate_triggered: boolean;
  security_gate_reason: string | null;
  provisional: boolean;
  dimensions: Dimension[];
  deductions: Deduction[];
}

export interface RuleResult {
  rule_id: string;
  category: Category;
  status: RuleStatus;
  message: string;
  evidence_count: number;
}
export interface Report {
  id: string;
  provider: 'github';
  provider_repository_id: number;
  commit_sha: string;
  branch: string | null;
  created_at: string;
  engine_version: string;
  rule_version: string;
  scoring_version: string;
  scan_policy_version: string;
  coverage: Coverage;
  score: Score;
  findings: Finding[];
  risk_summary: {
    total_findings: number;
    by_severity: Record<Severity, number>;
    by_category: Record<Category, number>;
    highest_severity: Severity | null;
  };
  technologies: { name: string; version: string | null }[];
  rule_results: RuleResult[];
}
export interface ReportRecord {
  report: Report;
  repository: { name: string; url: string } | null;
  cached: boolean;
}

export interface ScanAcceptance { task_id: string; status: ScanStatus; progress: number }
export interface ScanTask {
  id: string;
  status: ScanStatus;
  progress: number;
  report_id: string | null;
  error_code: string | null;
  cache_hit: boolean;
}
export interface ScanProgress { id?: string; status?: ScanStatus; progress: number; reconnecting?: boolean }
export interface ScanMessage { tone: 'error' | 'info'; text: string }
export interface AiAdvice {
  id: string;
  status: AiStatus;
  provider_mode: AiMode;
  simulated: boolean;
  model: string;
  created_at: string;
  summary: string;
  error_code: string | null;
  remediation_plan: {
    title: string;
    priority: Severity;
    description: string;
    affected_files: string[];
    related_finding_ids: string[];
  }[];
  recommended_environment: {
    language_runtime: string | null;
    package_manager: string | null;
    system_dependencies: string[];
    env_variables: string[];
    setup_commands: string[];
    notes: string | null;
  } | null;
  coding_prompt: string | null;
  limitations: string[];
}
