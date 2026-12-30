// Offline verifiable analysis report generator (Markdown & standalone HTML).
// Explicitly separates confirmed binary facts from inferred/approximate items.

import { hex } from '../pe/pe';
import type { EvidenceItem, EvidenceSummary } from './model';
import type { ProjectGraph } from '../graph/projectGraph';

export interface AnalysisReportInput {
  fileName: string;
  fileSize: number;
  sha256: string;
  projectName: string;
  compileMode: string;
  vbVersion: number;
  objectCount: number;
  procedureCount: number;
  controlCount: number;
  declareCount: number;
  resourceCount: number;
  evidenceItems: EvidenceItem[];
  evidenceSummary: EvidenceSummary;
  graphSummary: ProjectGraph['summary'];
}

function escHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function generateAnalysisReport(input: AnalysisReportInput, format: 'markdown' | 'html'): string {
  const reviewItems = input.evidenceItems.filter(
    i => i.reconstruction_status === 'UNRESOLVED' || i.reconstruction_status === 'INFERRED' || i.validation_status === 'DISPUTED',
  );
  const now = new Date().toISOString();

  if (format === 'markdown') {
    const L: string[] = [
      `# VBLens Static Analysis Report — ${input.fileName}`,
      '',
      `- **Generated:** ${now}`,
      `- **SHA-256:** \`${input.sha256}\``,
      `- **File Size:** ${input.fileSize.toLocaleString()} bytes`,
      `- **Project:** ${input.projectName || '(unnamed)'} (VB${input.vbVersion}, ${input.compileMode})`,
      '',
      '## Inventory',
      `- Objects: ${input.objectCount}`,
      `- Procedures: ${input.procedureCount} (Unreachable static candidates: ${input.graphSummary.unreachableCandidateCount})`,
      `- Controls: ${input.controlCount}`,
      `- External API Declares: ${input.declareCount}`,
      `- Unified Resources: ${input.resourceCount}`,
      '',
      '## Evidence & Provenance Summary',
      `| Reconstruction Status | Count |`,
      `|---|---:|`,
      `| EXACT (confirmed binary facts) | ${input.evidenceSummary.byStatus.EXACT} |`,
      `| RECONSTRUCTED | ${input.evidenceSummary.byStatus.RECONSTRUCTED} |`,
      `| INFERRED (heuristic) | ${input.evidenceSummary.byStatus.INFERRED} |`,
      `| APPROXIMATE | ${input.evidenceSummary.byStatus.APPROXIMATE} |`,
      `| UNRESOLVED | ${input.evidenceSummary.byStatus.UNRESOLVED} |`,
      '',
      `## Priority Review Items (${reviewItems.length})`,
    ];
    for (const r of reviewItems.slice(0, 100)) {
      L.push(`- \`0x${hex(r.source_address, 8)}\` **${r.entity_name}** [${r.confidence_level} / ${r.reconstruction_status} / ${r.rule_id}] — ${r.evidence_description}`);
    }
    if (reviewItems.length > 100) L.push(`- *(and ${reviewItems.length - 100} more — export full Evidence CSV/JSON for complete list)*`);
    return L.join('\n') + '\n';
  }

  // Standalone offline HTML report
  const rows = reviewItems.slice(0, 150).map(r => `
    <tr>
      <td><code>0x${hex(r.source_address, 8)}</code></td>
      <td><code>${escHtml(r.entity_name)}</code></td>
      <td>${escHtml(r.confidence_level)}</td>
      <td>${escHtml(r.reconstruction_status)}</td>
      <td><code>${escHtml(r.rule_id)}</code></td>
      <td>${escHtml(r.evidence_description)}</td>
    </tr>`).join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>VBLens Report — ${escHtml(input.fileName)}</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0e131d; color: #e2e8f0; margin: 0; padding: 28px; line-height: 1.5; }
  h1, h2 { margin: 0 0 12px; }
  .meta { background: #161d2b; border: 1px solid #263147; border-radius: 10px; padding: 14px 18px; margin-bottom: 18px; font-size: 13px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .card { background: #161d2b; border: 1px solid #263147; border-radius: 10px; padding: 12px 14px; }
  .card .n { font-size: 22px; font-weight: 700; }
  .card .l { font-size: 12px; color: #94a3b8; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; background: #161d2b; border: 1px solid #263147; }
  th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #263147; }
  th { background: #1c2537; color: #94a3b8; font-size: 11px; text-transform: uppercase; }
  code { font-family: Consolas, monospace; color: #93c5fd; }
</style></head><body>
<h1>VBLens Static Analysis Report — ${escHtml(input.fileName)}</h1>
<div class="meta">
  <div><b>SHA-256:</b> <code>${escHtml(input.sha256)}</code></div>
  <div><b>Project:</b> ${escHtml(input.projectName || '(unnamed)')} · VB${input.vbVersion} · ${escHtml(input.compileMode)} · ${input.fileSize.toLocaleString()} bytes</div>
  <div><b>Generated:</b> ${escHtml(now)}</div>
</div>
<div class="grid">
  <div class="card"><div class="n">${input.evidenceSummary.byStatus.EXACT}</div><div class="l">EXACT Facts</div></div>
  <div class="card"><div class="n">${input.evidenceSummary.byStatus.RECONSTRUCTED}</div><div class="l">RECONSTRUCTED</div></div>
  <div class="card"><div class="n">${input.evidenceSummary.byStatus.INFERRED}</div><div class="l">INFERRED</div></div>
  <div class="card"><div class="n">${input.evidenceSummary.byStatus.APPROXIMATE}</div><div class="l">APPROXIMATE</div></div>
  <div class="card"><div class="n">${input.evidenceSummary.byStatus.UNRESOLVED}</div><div class="l">UNRESOLVED</div></div>
</div>
<h2>Priority Review Items (${reviewItems.length})</h2>
<table><thead><tr><th>Address</th><th>Entity</th><th>Confidence</th><th>Status</th><th>Rule</th><th>Description</th></tr></thead>
<tbody>${rows || '<tr><td colspan="6">No unresolved or heuristic review items.</td></tr>'}</tbody></table>
</body></html>`;
}
