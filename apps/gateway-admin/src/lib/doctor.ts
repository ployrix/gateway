import type { Versions } from './types';

export const levels = ['critical', 'warning', 'recommendation', 'unknown', 'passed'] as const;
export type Severity = typeof levels[number];
export const tone = { critical: 'bad', warning: 'warn', recommendation: 'neutral', unknown: 'neutral', passed: 'ok' } as const;
export const labels = { critical: 'Critical', warning: 'Warning', recommendation: 'Recommendation', unknown: 'Unknown', passed: 'Passed' };

export interface Finding {
  id: string;
  severity: Severity;
  category: string;
  area: 'security' | 'performance' | 'reliability';
  subject: string;
  title: string;
  evidence: string;
  expected: string;
  explanation: string;
  fix: string;
  risk?: string;
  basis: 'heuristic' | 'measured';
  auto_fix: boolean;
}

export interface DoctorRun {
  version: number;
  domains: string[];
  report: {
    generated_at_unix: number;
    sources: string[];
    summary: Record<Severity, number>;
    findings: Finding[];
  };
}

export interface FixRequest { base: number; id: string; subject: string }
export interface FixPreview {
  digest: string;
  plan: {
    edits: { finding: string; pointer: string; before: unknown; after: unknown }[];
    valid: boolean;
    errors?: string[];
  };
}

export const tabs = ['Overview', 'Domains', 'Security', 'Performance', 'TLS', 'Backends', 'Recommendations', 'History'].map((label) => {
  const id = label.toLowerCase();
  return { label, id, href: `#/doctor/${id}` };
});

export function findingsFor(findings: Finding[], tab: string, domain: string) {
  return findings.filter((f) => {
    switch (tab) {
      case 'domains': return !!domain && f.subject === domain;
      case 'security':
      case 'performance': return f.area === tab;
      case 'tls': return f.category === 'tls';
      case 'backends': return f.category === 'upstream';
      case 'recommendations': return f.auto_fix || f.severity === 'recommendation' ||
        (f.category === 'config' && ['critical', 'warning'].includes(f.severity));
      default: return true;
    }
  });
}

// Notes identify entries in the shared version list, never grant permission.
export function doctorBase(note: string) {
  const match = /^Doctor CFG-[0-9]+ from version ([0-9]+)$/.exec(note);
  return match ? Number(match[1]) : null;
}

// Never jump over unrelated successful changes. Only offer a one-step undo for
// the current Doctor version, and send its id as the optimistic lock.
export function undoTarget(data: Versions | null) {
  if (!data || data.current === null) return null;
  const base = data.current;
  const current = data.versions.find((v) => v.id === base);
  if (!current?.applied) return null;
  const previous = data.versions.find((v) => v.applied && v.id < base);
  return previous && previous.id === doctorBase(current.note) ? { base, id: previous.id } : null;
}
