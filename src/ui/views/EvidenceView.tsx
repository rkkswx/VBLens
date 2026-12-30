import { useMemo, useState } from 'react';
import type { ConfidenceLevel, EvidenceItem, EvidenceSummary, ReconstructionStatus, ValidationStatus } from '../types';
import { I } from '../icons';

const hx = (v: number) => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');

export interface EvidenceViewProps {
  items: EvidenceItem[];
  summary: EvidenceSummary;
  onNavigate: (va: number, newTab?: boolean) => void;
  onReview: (id: string, status: ValidationStatus, note?: string) => void;
  onExport: (format: 'json' | 'csv') => void;
}

const CONF_COLOR: Record<ConfidenceLevel, string> = {
  HIGH: 'var(--ok)',
  MEDIUM: '#f5b84a',
  LOW: '#ff6b7a',
  UNKNOWN: 'var(--muted)',
};

const STATUS_COLOR: Record<ReconstructionStatus, string> = {
  EXACT: '#6fe8b2',
  RECONSTRUCTED: '#7cb5ff',
  INFERRED: '#f5b84a',
  APPROXIMATE: '#d6a4ff',
  UNRESOLVED: '#ff6b7a',
};

export function EvidenceView({ items, summary, onNavigate, onReview, onExport }: EvidenceViewProps) {
  const [q, setQ] = useState('');
  const [conf, setConf] = useState<string>('ALL');
  const [status, setStatus] = useState<string>('ALL');
  const [etype, setEtype] = useState<string>('ALL');
  const [val, setVal] = useState<string>('ALL');

  const filtered = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return items.filter(it => {
      if (conf !== 'ALL' && it.confidence_level !== conf) return false;
      if (status !== 'ALL' && it.reconstruction_status !== status) return false;
      if (etype !== 'ALL' && it.evidence_type !== etype) return false;
      if (val !== 'ALL' && it.validation_status !== val) return false;
      if (ql && !it.entity_name.toLowerCase().includes(ql) && !it.evidence_description.toLowerCase().includes(ql) && !it.rule_id.toLowerCase().includes(ql) && !hx(it.source_address).toLowerCase().includes(ql)) {
        return false;
      }
      return true;
    });
  }, [items, q, conf, status, etype, val]);

  const types = useMemo(() => Object.keys(summary.byType).sort(), [summary]);

  return (
    <div className="tbl-wrap" data-testid="evidence-view">
      <div className="tbl-tools" style={{ flexWrap: 'wrap', height: 'auto', padding: '8px 12px', gap: 8 }}>
        <div className="filter" style={{ margin: 0, width: 220 }}>
          <I.search size={13} color="#7f8aa0" />
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="Filter evidence, rule, address…" />
          {q && <span style={{ cursor: 'pointer', color: 'var(--muted)' }} onClick={() => setQ('')}><I.x size={12} /></span>}
        </div>
        <select className="btn sm" value={conf} onChange={e => setConf(e.target.value)} title="Filter by confidence">
          <option value="ALL">Confidence: All</option>
          <option value="HIGH">HIGH ({summary.byConfidence.HIGH})</option>
          <option value="MEDIUM">MEDIUM ({summary.byConfidence.MEDIUM})</option>
          <option value="LOW">LOW ({summary.byConfidence.LOW})</option>
          <option value="UNKNOWN">UNKNOWN ({summary.byConfidence.UNKNOWN})</option>
        </select>
        <select className="btn sm" value={status} onChange={e => setStatus(e.target.value)} title="Filter by reconstruction status">
          <option value="ALL">Status: All</option>
          <option value="EXACT">EXACT ({summary.byStatus.EXACT})</option>
          <option value="RECONSTRUCTED">RECONSTRUCTED ({summary.byStatus.RECONSTRUCTED})</option>
          <option value="INFERRED">INFERRED ({summary.byStatus.INFERRED})</option>
          <option value="APPROXIMATE">APPROXIMATE ({summary.byStatus.APPROXIMATE})</option>
          <option value="UNRESOLVED">UNRESOLVED ({summary.byStatus.UNRESOLVED})</option>
        </select>
        <select className="btn sm" value={etype} onChange={e => setEtype(e.target.value)} title="Filter by entity type">
          <option value="ALL">Type: All</option>
          {types.map(t => <option key={t} value={t}>{t} ({summary.byType[t]})</option>)}
        </select>
        <select className="btn sm" value={val} onChange={e => setVal(e.target.value)} title="Filter by review status">
          <option value="ALL">Review: All</option>
          <option value="UNREVIEWED">Unreviewed ({summary.byValidation.UNREVIEWED})</option>
          <option value="VERIFIED">Verified ({summary.byValidation.VERIFIED})</option>
          <option value="CORRECTED">Corrected ({summary.byValidation.CORRECTED})</option>
          <option value="DISPUTED">Disputed ({summary.byValidation.DISPUTED})</option>
        </select>
        <div className="spacer" />
        <span className="muted" style={{ fontSize: 11.5 }}>{filtered.length.toLocaleString()} / {summary.total.toLocaleString()}</span>
        <button className="btn sm" onClick={() => onExport('csv')} title="Export evidence report as CSV"><I.download size={12} /> CSV</button>
        <button className="btn sm" onClick={() => onExport('json')} title="Export evidence report as JSON"><I.download size={12} /> JSON</button>
      </div>
      <div className="tbl-head" style={{ gap: 10 }}>
        <span style={{ width: 92, flex: 'none' }}>Address</span>
        <span style={{ width: 190, flex: 'none' }}>Entity</span>
        <span style={{ width: 82, flex: 'none' }}>Type</span>
        <span style={{ width: 76, flex: 'none' }}>Confidence</span>
        <span style={{ width: 116, flex: 'none' }}>Status</span>
        <span style={{ flex: 1 }}>Evidence &amp; Rule</span>
        <span style={{ width: 130, flex: 'none', textAlign: 'right' }}>Review</span>
      </div>
      <div style={{ flex: 1, overflow: 'auto', minHeight: 0 }}>
        {filtered.slice(0, 2000).map(it => (
          <div key={it.id} className="xitem" style={{ padding: '5px 12px', gap: 10, borderBottom: '1px solid var(--border)', borderRadius: 0 }}
            onClick={e => { const addr = it.procedure_address ?? it.source_address; if (addr) onNavigate(addr, e.ctrlKey || e.metaKey); }}>
            <span className="a" style={{ width: 92, flex: 'none' }}>{hx(it.source_address)}</span>
            <span style={{ width: 190, flex: 'none', fontFamily: 'var(--mono)', fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={it.entity_name}>{it.entity_name}</span>
            <span className="muted" style={{ width: 82, flex: 'none', fontSize: 11 }}>{it.evidence_type}</span>
            <span style={{ width: 76, flex: 'none', fontSize: 11, fontWeight: 600, color: CONF_COLOR[it.confidence_level] }}>{it.confidence_level}</span>
            <span style={{ width: 116, flex: 'none', fontSize: 11, fontWeight: 600, color: STATUS_COLOR[it.reconstruction_status] }}>{it.reconstruction_status}</span>
            <span style={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: 11.5 }} title={`${it.evidence_description}\nRule: ${it.rule_id}${it.note ? '\nNote: ' + it.note : ''}`}>
              {it.evidence_description} <span className="faint">[{it.rule_id}]</span>
            </span>
            <span style={{ width: 130, flex: 'none', display: 'flex', justifyContent: 'flex-end', gap: 4 }} onClick={e => e.stopPropagation()}>
              <button className={'btn sm ghost'} style={it.validation_status === 'VERIFIED' ? { color: 'var(--ok)', borderColor: 'var(--ok)' } : undefined}
                title="Mark verified" onClick={() => onReview(it.id, it.validation_status === 'VERIFIED' ? 'UNREVIEWED' : 'VERIFIED', it.note)}>✓</button>
              <button className={'btn sm ghost'} style={it.validation_status === 'DISPUTED' ? { color: '#ff6b7a', borderColor: '#ff6b7a' } : undefined}
                title="Mark disputed" onClick={() => onReview(it.id, it.validation_status === 'DISPUTED' ? 'UNREVIEWED' : 'DISPUTED', it.note)}>!</button>
            </span>
          </div>
        ))}
        {filtered.length > 2000 && (
          <div className="muted" style={{ padding: 12, textAlign: 'center', fontSize: 12 }}>
            Showing first 2,000 of {filtered.length.toLocaleString()} items — refine filters or export JSON/CSV for the full dataset.
          </div>
        )}
      </div>
    </div>
  );
}
