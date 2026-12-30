import { useEffect, useMemo, useState } from 'react';
import { rpc } from '../rpc';
import type { BinaryRuntimeProfile, RuntimeFuncInfo, RuntimeRiskTag } from '../types';

const RISK_COLOR: Record<RuntimeRiskTag, string> = {
  BENIGN: 'var(--muted)',
  MEMORY_UNSAFE: '#ff6b7a',
  PROCESS_EXEC: '#ff6b7a',
  COM_DYNAMIC: '#f5b84a',
  FILESYSTEM: '#7cb5ff',
  REGISTRY: '#c4b5fd',
};

export function RuntimeIntelView({
  onShowXrefs,
  say,
}: {
  onShowXrefs: (va: number, name: string) => void;
  say: (m: string, err?: boolean) => void;
}) {
  const [profile, setProfile] = useState<BinaryRuntimeProfile | null>(null);
  const [catalog, setCatalog] = useState<RuntimeFuncInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [scope, setScope] = useState<'used' | 'catalog'>('used');
  const [query, setQuery] = useState('');
  const [catFilter, setCatFilter] = useState('ALL');
  const [riskFilter, setRiskFilter] = useState<'ALL' | 'FLAGGED' | RuntimeRiskTag>('ALL');
  const [selectedName, setSelectedName] = useState<string>('');

  useEffect(() => {
    setLoading(true);
    rpc.call<{ profile: BinaryRuntimeProfile; catalog: RuntimeFuncInfo[] }>('runtimeIntel', [])
      .then(res => {
        setProfile(res.profile);
        setCatalog(res.catalog);
        if (res.profile.items.length) {
          setSelectedName(res.profile.flagged[0]?.info.name ?? res.profile.items[0].info.name);
        } else if (res.catalog.length) {
          setScope('catalog');
          setSelectedName(res.catalog[0].name);
        }
      })
      .catch(e => say((e as Error).message, true))
      .finally(() => setLoading(false));
  }, []); // eslint-disable-line

  const usageByName = useMemo(() => {
    const m = new Map<string, { iat: number; uses: number; refs: number[] }>();
    for (const u of profile?.items ?? []) m.set(u.info.name.toLowerCase(), { iat: u.iat, uses: u.uses, refs: u.refs });
    return m;
  }, [profile]);

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const c of catalog) set.add(c.category);
    return ['ALL', ...[...set].sort()];
  }, [catalog]);

  const rows = useMemo(() => {
    const source: RuntimeFuncInfo[] = scope === 'used' ? (profile?.items.map(x => x.info) ?? []) : catalog;
    const q = query.trim().toLowerCase();
    return source.filter(info => {
      if (catFilter !== 'ALL' && info.category !== catFilter) return false;
      if (riskFilter === 'FLAGGED' && info.riskTag === 'BENIGN') return false;
      if (riskFilter !== 'ALL' && riskFilter !== 'FLAGGED' && info.riskTag !== riskFilter) return false;
      if (!q) return true;
      return (
        info.name.toLowerCase().includes(q) ||
        info.vbEquivalent.toLowerCase().includes(q) ||
        info.category.toLowerCase().includes(q) ||
        String(info.vb6Ordinal ?? '') === q ||
        String(info.vb5Ordinal ?? '') === q
      );
    });
  }, [scope, profile, catalog, query, catFilter, riskFilter]);

  const selected = useMemo(
    () => catalog.find(c => c.name.toLowerCase() === selectedName.toLowerCase()) ?? rows[0],
    [catalog, selectedName, rows],
  );
  const selectedUsage = selected ? usageByName.get(selected.name.toLowerCase()) : undefined;

  if (loading) return <div className="empty">Loading MSVBVM50/60 runtime intelligence…</div>;

  return (
    <div className="tbl-wrap" data-testid="runtime-intel">
      <div className="tbl-tools" style={{ gap: 8, flexWrap: 'wrap', height: 'auto', padding: '8px 12px' }}>
        <div className="seg">
          <button className={scope === 'used' ? 'on' : ''} onClick={() => setScope('used')}>
            Used in Binary ({profile?.totalUsed ?? 0})
          </button>
          <button className={scope === 'catalog' ? 'on' : ''} onClick={() => setScope('catalog')}>
            Full MSVBVM60 Catalog ({catalog.length})
          </button>
        </div>
        <input
          className="search-in"
          style={{ width: 210 }}
          placeholder="Filter name, VB6 syntax, or ordinal…"
          value={query}
          onChange={e => setQuery(e.target.value)}
        />
        <select className="btn sm" value={catFilter} onChange={e => setCatFilter(e.target.value)}>
          {categories.map(c => <option key={c} value={c}>{c === 'ALL' ? 'All Categories' : c}</option>)}
        </select>
        <select className="btn sm" value={riskFilter} onChange={e => setRiskFilter(e.target.value as 'ALL' | 'FLAGGED' | RuntimeRiskTag)}>
          <option value="ALL">All Risk Levels</option>
          <option value="FLAGGED">Flagged Only ({profile?.flagged.length ?? 0})</option>
          <option value="PROCESS_EXEC">PROCESS_EXEC</option>
          <option value="MEMORY_UNSAFE">MEMORY_UNSAFE</option>
          <option value="COM_DYNAMIC">COM_DYNAMIC</option>
          <option value="FILESYSTEM">FILESYSTEM</option>
          <option value="REGISTRY">REGISTRY</option>
          <option value="BENIGN">BENIGN</option>
        </select>
        <div className="spacer" />
        {profile && (
          <span className="muted" style={{ fontSize: 11.5 }}>
            {profile.dll} · {profile.totalCalls} call sites · {profile.flagged.length} flagged APIs
          </span>
        )}
      </div>

      <div style={{ flex: 1, minHeight: 0, display: 'grid', gridTemplateColumns: '1.35fr 1fr', overflow: 'hidden' }}>
        {/* Left: Function list */}
        <div style={{ borderRight: '1px solid var(--border)', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
          <div className="tbl-head">
            <span style={{ width: 52, flex: 'none' }}>Ord</span>
            <span style={{ width: 175, flex: 'none' }}>Runtime Export</span>
            <span style={{ flex: 1 }}>VB6 Equivalent</span>
            <span style={{ width: 115, flex: 'none' }}>Category</span>
            <span style={{ width: 95, flex: 'none' }}>Risk</span>
            <span style={{ width: 46, flex: 'none', textAlign: 'right' }}>Uses</span>
          </div>
          <div style={{ flex: 1, overflow: 'auto', fontSize: 12 }}>
            {rows.map(info => {
              const u = usageByName.get(info.name.toLowerCase());
              const isSel = selected?.name === info.name;
              const rCol = RISK_COLOR[info.riskTag];
              return (
                <div
                  key={info.name}
                  onClick={() => setSelectedName(info.name)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 8, padding: '4px 12px', cursor: 'pointer',
                    background: isSel ? 'rgba(139,108,255,.18)' : undefined,
                    borderBottom: '1px solid var(--border)',
                  }}
                >
                  <span className="faint" style={{ width: 52, flex: 'none', fontFamily: 'var(--mono)', fontSize: 11 }}>
                    {info.vb6Ordinal ? `#${info.vb6Ordinal}` : '—'}
                  </span>
                  <span style={{ width: 175, flex: 'none', fontFamily: 'var(--mono)', color: '#7cb5ff', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {info.name}
                  </span>
                  <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {info.vbEquivalent}
                  </span>
                  <span className="muted" style={{ width: 115, flex: 'none', fontSize: 11, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {info.category}
                  </span>
                  <span style={{ width: 95, flex: 'none', fontSize: 10.5, fontFamily: 'var(--mono)', color: rCol }}>
                    {info.riskTag === 'BENIGN' ? '—' : info.riskTag}
                  </span>
                  <span style={{ width: 46, flex: 'none', textAlign: 'right', fontFamily: 'var(--mono)', fontSize: 11 }}>
                    {u ? u.uses : 0}
                  </span>
                </div>
              );
            })}
            {!rows.length && <div className="empty">No MSVBVM functions match the current filters.</div>}
          </div>
        </div>

        {/* Right: Detailed Runtime Intelligence Card */}
        <div style={{ display: 'flex', flexDirection: 'column', minHeight: 0, overflow: 'auto', padding: 12, gap: 10 }}>
          {!selected ? (
            <div className="empty">Select a runtime export to inspect its signature and behavior.</div>
          ) : (
            <>
              <div className="box" style={{ padding: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
                  <b style={{ fontFamily: 'var(--mono)', fontSize: 14, color: '#7cb5ff' }}>{selected.name}</b>
                  <span className="chip">{selected.category}</span>
                  <span className="chip" style={{ color: RISK_COLOR[selected.riskTag], borderColor: RISK_COLOR[selected.riskTag] }}>
                    {selected.riskTag}
                  </span>
                  <span className="chip" title={selected.curated ? 'Hand-curated MSVBVM60 specification' : 'Synthesized from MSVBVM naming conventions'}>
                    {selected.curated ? 'CURATED' : 'INFERRED_SPEC'}
                  </span>
                </div>
                <table className="props"><tbody>
                  <tr><td>VB6 Equivalent</td><td style={{ fontFamily: 'var(--mono)' }}>{selected.vbEquivalent}</td></tr>
                  <tr><td>Ordinals</td><td style={{ fontFamily: 'var(--mono)' }}>VB6: {selected.vb6Ordinal ? `#${selected.vb6Ordinal}` : '—'} · VB5: {selected.vb5Ordinal ? `#${selected.vb5Ordinal}` : '—'}</td></tr>
                  <tr><td>Calling Conv</td><td style={{ fontFamily: 'var(--mono)' }}>{selected.callingConvention}</td></tr>
                  <tr><td>Parameters</td><td style={{ fontFamily: 'var(--mono)' }}>({selected.params.join(', ')})</td></tr>
                  <tr><td>Return Type</td><td style={{ fontFamily: 'var(--mono)' }}>{selected.returnType}</td></tr>
                  <tr><td>Side Effects</td><td>{selected.sideEffects.length ? selected.sideEffects.join(', ') : 'None recorded'}</td></tr>
                </tbody></table>
              </div>

              <div className="box" style={{ padding: 12 }}>
                <h3 style={{ marginBottom: 6 }}>Internal Behavior</h3>
                <div style={{ fontSize: 12.5, lineHeight: 1.55 }}>{selected.behavior}</div>
              </div>

              {selectedUsage && (
                <div className="box" style={{ padding: 12 }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
                    <h3 style={{ margin: 0 }}>Binary Cross-References ({selectedUsage.uses})</h3>
                    {selectedUsage.uses > 0 && (
                      <button className="btn sm" onClick={() => onShowXrefs(selectedUsage.iat, selected.name)}>
                        Show All Call Sites
                      </button>
                    )}
                  </div>
                  <div className="muted" style={{ fontSize: 11.5, fontFamily: 'var(--mono)' }}>
                    IAT Slot: 0x{(selectedUsage.iat >>> 0).toString(16).toUpperCase().padStart(8, '0')}
                  </div>
                </div>
              )}

              <div className="box" style={{ padding: 12 }}>
                <h3 style={{ marginBottom: 6 }}>Related Runtime Functions ({selected.related.length})</h3>
                {!selected.related.length ? (
                  <div className="faint" style={{ fontSize: 11.5 }}>No direct runtime pairs recorded.</div>
                ) : (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {selected.related.map(rel => (
                      <button
                        key={rel}
                        className="btn sm ghost"
                        style={{ fontFamily: 'var(--mono)' }}
                        onClick={() => {
                          setScope('catalog');
                          setCatFilter('ALL');
                          setRiskFilter('ALL');
                          setQuery('');
                          setSelectedName(rel);
                        }}
                      >
                        {rel}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
