export type SecuritySubtab =
  | 'specs'
  | 'pentest'
  | 'audit'
  | 'remediate'
  | 'owasp'
  | 'surface'
  | 'history';

export interface SecuritySpec {
  spec_id: string;
  title: string;
  cwe?: string;
  category?: string;
  priority?: 'P0' | 'P1' | 'P2';
  endpoint?: string;
  acceptance_criteria?: string;
  status?: 'PASSED' | 'FAILED' | 'PENDING';
}

export interface SecurityVulnerability {
  vulnerability_id: string;
  vuln_id?: string;
  rule_id?: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  cwe: string;
  cvss?: number;
  affected_files?: string[];
  file?: string;
  line_number?: number;
  line?: number;
  endpoint?: string;
  method?: string;
  description: string;
  snippet?: string;
  impact?: string;
  recommended_fix?: string;
  poc_reproduction?: string;
  status: 'OPEN' | 'FIXED' | 'FIXED_PENDING_VERIFY' | 'FIXED_VERIFIED' | 'RE_OPENED' | 'IGNORED';
  source?: string;
}

export interface OwaspComplianceItem {
  category_code: string;
  category_name: string;
  status: 'COMPLIANT' | 'NON_COMPLIANT';
  finding_count: number;
  vulnerabilities?: string[];
}

export interface AttackSurfaceData {
  method: string;
  path: string;
  requires_auth?: boolean;
  file?: string;
  risk_level?: 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface SecuritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  fixed: number;
  total: number;
  score: number;
  grade: string;
}

export interface SecuritySession {
  session_id: string;
  source_type: 'dex_project' | 'zip' | 'git';
  project_id?: number;
  project_name?: string;
  app_url?: string;
  backend_url?: string;
  status: 'created' | 'running' | 'completed' | 'failed' | 'error';
  progress: number;
  verdict: 'PASS' | 'FAIL' | 'PENDING' | 'INTERRUPTED';
  score: number;
  grade: string;
  quality_gate: 'PASS' | 'FAIL';
  scan_mode: string;
  code_dir?: string;
  created_by?: string;
  created_at: string;
  updated_at?: string;
  results: {
    specs?: SecuritySpec[];
    vulnerabilities?: SecurityVulnerability[];
    defect_package?: any;
    summary?: SecuritySummary;
    owasp?: OwaspComplianceItem[];
    attack_surface?: AttackSurfaceData[];
  };
  report_markdown?: string;
}

export interface SecurityPatch {
  vulnerability_id: string;
  file: string;
  diff: string;
  syntax_valid: boolean;
  applied_at: string;
  source?: string;
}
