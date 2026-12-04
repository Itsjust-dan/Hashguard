import { AuditHashResult, AuditMode } from './auditor';

export interface AuditReportSummary {
  generatedAt: string;
  auditMode: AuditMode;
  totalHashes: number;
  crackedCount: number;
  criticalCount: number;
  weakCount: number;
  strongCount: number;
  elapsedMs: number;
  hashesPerSec: number;
  results: AuditHashResult[];
}

export function buildReportSummary(
  results: AuditHashResult[],
  auditMode: AuditMode,
  elapsedMs: number,
  hashesPerSec: number
): AuditReportSummary {
  return {
    generatedAt: new Date().toISOString(),
    auditMode,
    totalHashes: results.length,
    crackedCount: results.filter((r) => r.status === 'Cracked').length,
    criticalCount: results.filter((r) => r.severity === 'Critical').length,
    weakCount: results.filter((r) => r.severity === 'Weak').length,
    strongCount: results.filter((r) => r.severity === 'Strong').length,
    elapsedMs: Math.round(elapsedMs),
    hashesPerSec,
    results,
  };
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function exportReportAsJson(summary: AuditReportSummary): string {
  return JSON.stringify(summary, null, 2);
}

export function exportReportAsCsv(summary: AuditReportSummary): string {
  const headers = [
    'ID',
    'Algorithm',
    'Salted',
    'Status',
    'Severity',
    'RecoveredPlaintext',
    'TimeToCrackMs',
    'HashPreview',
    'NISTFindings',
    'Remediation',
  ];

  const rows = summary.results.map((r) => [
    r.id,
    r.info.algorithm,
    r.info.salted ? 'Yes' : 'No',
    r.status,
    r.severity,
    r.recoveredPlaintext ?? '',
    r.timeToCrackMs?.toString() ?? '',
    r.hash,
    r.nistFindings.join(' | '),
    r.remediation,
  ]);

  const csvLines = [headers, ...rows].map((cols) =>
    cols.map((val) => `"${String(val).replace(/"/g, '""')}"`).join(',')
  );

  return csvLines.join('\n');
}

export function exportReportAsHtml(summary: AuditReportSummary): string {
  const rowsHtml = summary.results
    .map(
      (r) => `
      <tr>
        <td style="font-family:monospace;font-size:12px;">${escapeHtml(r.hash.slice(0, 32))}${r.hash.length > 32 ? '...' : ''}</td>
        <td>${escapeHtml(r.info.algorithm)}</td>
        <td>${r.info.salted ? 'Salted' : 'Unsalted'}</td>
        <td><strong>${escapeHtml(r.severity)}</strong></td>
        <td>${escapeHtml(r.status)}${r.recoveredPlaintext ? ` (${escapeHtml(r.recoveredPlaintext)})` : ''}</td>
        <td>${escapeHtml(r.nistFindings.join(' '))}</td>
        <td>${escapeHtml(r.remediation)}</td>
      </tr>`
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>HashGuard Offline Password Security Audit Report</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0B0F17; color: #E2E8F0; padding: 32px; line-height: 1.5; }
    h1, h2 { color: #F8FAFC; margin-bottom: 8px; }
    .disclaimer { border: 1px solid #334155; background: #111827; padding: 12px 16px; border-radius: 8px; font-size: 13px; color: #94A3B8; margin-bottom: 24px; }
    .metrics { display: grid; grid-template-columns: repeat(4, minmax(140px, 1fr)); gap: 16px; margin-bottom: 28px; }
    .metric { background: #111827; border: 1px solid #1E293B; border-radius: 8px; padding: 16px; }
    .metric-label { font-size: 12px; color: #94A3B8; }
    .metric-val { font-size: 24px; font-weight: 700; color: #F8FAFC; font-family: monospace; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #1E293B; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1E293B; font-size: 13px; vertical-align: top; }
    th { background: #0F172A; color: #94A3B8; font-weight: 600; }
  </style>
</head>
<body>
  <h1>HashGuard Offline Password Security Audit Report</h1>
  <p style="color:#94A3B8;font-size:13px;">Generated: ${escapeHtml(summary.generatedAt)} · Audit Mode: ${escapeHtml(summary.auditMode)} · Measured Rate: ${summary.hashesPerSec.toLocaleString()} H/s</p>
  <div class="disclaimer">
    Authorized Defensive Audit Notice: Generated strictly offline on user-supplied hashes. Mapped to NIST SP 800-63B Memorized Secret Verifier guidelines.
  </div>
  <div class="metrics">
    <div class="metric"><div class="metric-label">Total Hashes</div><div class="metric-val">${summary.totalHashes}</div></div>
    <div class="metric"><div class="metric-label">Critical (Recovered)</div><div class="metric-val" style="color:#EF4444;">${summary.criticalCount}</div></div>
    <div class="metric"><div class="metric-label">Weak Algorithm</div><div class="metric-val" style="color:#F59E0B;">${summary.weakCount}</div></div>
    <div class="metric"><div class="metric-label">Strong / Compliant</div><div class="metric-val" style="color:#10B981;">${summary.strongCount}</div></div>
  </div>
  <h2>Detailed Hash Findings &amp; Remediation</h2>
  <table>
    <thead>
      <tr>
        <th>Hash</th>
        <th>Algorithm</th>
        <th>Salt</th>
        <th>Severity</th>
        <th>Status</th>
        <th>NIST 800-63B Mapping</th>
        <th>Remediation</th>
      </tr>
    </thead>
    <tbody>
      ${rowsHtml}
    </tbody>
  </table>
</body>
</html>`;
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
