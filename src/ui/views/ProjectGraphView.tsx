import { useMemo, useState } from 'react';
import type { ProjectGraph, ProjectGraphNode } from '../types';
import { I } from '../icons';

const hx = (v: number) => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');

const KIND_COLOR: Record<string, string> = {
  form: '#8b6cff',
  usercontrol: '#b7a5ff',
  module: '#7cb5ff',
  class: '#22d3ee',
  procedure: '#6fe8b2',
  event: '#f5b84a',
  control: '#c0c9d9',
  api: '#ff6b7a',
  dll: '#ff9e7d',
  ocx: '#e08cff',
  resource: '#9ee86f',
};

export interface ProjectGraphViewProps {
  graph: ProjectGraph;
  onNavigateVA: (va: number, newTab?: boolean) => void;
  onOpenObject: (obj: number) => void;
}

export function ProjectGraphView({ graph, onNavigateVA, onOpenObject }: ProjectGraphViewProps) {
  const [q, setQ] = useState('');
  const [kind, setKind] = useState<string>('ALL');
  const [onlyUnreach, setOnlyUnreach] = useState(false);
  const [selId, setSelId] = useState<string | undefined>(() => graph.nodes[0]?.id);

  const nodeById = useMemo(() => new Map(graph.nodes.map(n => [n.id, n])), [graph]);

  const filtered = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return graph.nodes.filter(n => {
      if (kind !== 'ALL' && n.kind !== kind) return false;
      if (onlyUnreach && !n.unreachableCandidate) return false;
      if (ql && !n.label.toLowerCase().includes(ql) && !(n.detail ?? '').toLowerCase().includes(ql)) return false;
      return true;
    });
  }, [graph.nodes, q, kind, onlyUnreach]);

  const sel = selId ? nodeById.get(selId) : undefined;
  const incoming = useMemo(() => sel ? graph.edges.filter(e => e.to === sel.id) : [], [graph.edges, sel]);
  const outgoing = useMemo(() => sel ? graph.edges.filter(e => e.from === sel.id) : [], [graph.edges, sel]);

  const openNode = (n: ProjectGraphNode, newTab?: boolean) => {
    if (n.va && (n.kind === 'procedure' || n.kind === 'event' || n.kind === 'api')) onNavigateVA(n.va, newTab);
    else if (n.obj !== undefined && (n.kind === 'form' || n.kind === 'module' || n.kind === 'class' || n.kind === 'usercontrol' || n.kind === 'control')) onOpenObject(n.obj);
  };

  const kinds = useMemo(() => Object.keys(graph.summary.byNodeKind).sort(), [graph.summary]);

  return (
    <div className="tbl-wrap" data-testid="project-graph">
      <div className="tbl-tools" style={{ gap: 8, flexWrap: 'wrap', height: 'auto', padding: '8px 12px' }}>
        <div className="filter" style={{ margin: 0, width: 220 }}>
          <I.search size={13} color="#7f8aa0" />
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="Search nodes, APIs, forms…" />
          {q && <span style={{ cursor: 'pointer', color: 'var(--muted)' }} onClick={() => setQ('')}><I.x size={12} /></span>}
        </div>
        <select className="btn sm" value={kind} onChange={e => setKind(e.target.value)}>
          <option value="ALL">All kinds ({graph.summary.nodeCount})</option>
          {kinds.map(k => <option key={k} value={k}>{k} ({graph.summary.byNodeKind[k]})</option>)}
        </select>
        <label className="tog" style={{ fontSize: 12 }}>
          <input type="checkbox" checked={onlyUnreach} onChange={e => setOnlyUnreach(e.target.checked)} />
          Unreachable candidates ({graph.summary.unreachableCandidateCount})
        </label>
        <div className="spacer" />
        <span className="muted" style={{ fontSize: 11.5 }}>
          {filtered.length.toLocaleString()} nodes · {graph.summary.edgeCount.toLocaleString()} edges
        </span>
      </div>

      <div style={{ flex: 1, minHeight: 0, display: 'grid', gridTemplateColumns: '340px 1fr', overflow: 'hidden' }}>
        {/* Left: Node directory */}
        <div style={{ borderRight: '1px solid var(--border)', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
          <div className="tbl-head">
            <span style={{ width: 78, flex: 'none' }}>Kind</span>
            <span style={{ flex: 1 }}>Node</span>
            <span style={{ width: 58, flex: 'none', textAlign: 'right' }}>In/Out</span>
          </div>
          <div style={{ flex: 1, overflow: 'auto' }}>
            {filtered.slice(0, 2000).map(n => (
              <div key={n.id} className={'xitem' + (sel?.id === n.id ? ' on' : '')}
                style={{ padding: '4px 10px', borderBottom: '1px solid var(--border)', borderRadius: 0, background: sel?.id === n.id ? 'var(--sel)' : undefined }}
                onClick={() => setSelId(n.id)}
                onDoubleClick={() => openNode(n, true)}>
                <span style={{ width: 78, flex: 'none', fontSize: 10.5, fontWeight: 600, color: KIND_COLOR[n.kind] ?? 'var(--muted)' }}>{n.kind}</span>
                <span className="n" style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }} title={n.label}>{n.label}</span>
                {n.unreachableCandidate && <span className="dlayer-tag" title="Zero static callers; may still be called dynamically">0-ref</span>}
                <span className="faint" style={{ width: 46, flex: 'none', textAlign: 'right', fontFamily: 'var(--mono)', fontSize: 10.5 }}>{n.inDegree}/{n.outDegree}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Right: Relationship inspector & neighborhood SVG */}
        <div style={{ overflow: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 12 }}>
          {!sel ? <div className="muted">Select a node to inspect its relationships.</div> : (
            <>
              <div className="box" style={{ padding: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span className="chip" style={{ color: KIND_COLOR[sel.kind], borderColor: KIND_COLOR[sel.kind] }}>{sel.kind}</span>
                  <b style={{ fontFamily: 'var(--mono)', fontSize: 14 }}>{sel.label}</b>
                  {sel.va !== undefined && <span className="faint" style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }}>{hx(sel.va)}</span>}
                  <div className="spacer" />
                  {(sel.va !== undefined || sel.obj !== undefined) && (
                    <button className="btn sm" onClick={() => openNode(sel, true)}>Open in Workspace</button>
                  )}
                </div>
                {sel.unreachableCandidate && (
                  <div className="muted" style={{ marginTop: 8, fontSize: 12, color: '#f5b84a' }}>
                    Unreachable candidate: no static callers detected (may still be invoked dynamically via CallByName, AddressOf, Timer, or COM vtable).
                  </div>
                )}
              </div>

              <div className="grid2">
                <div className="box" style={{ padding: 12 }}>
                  <h3>Incoming ({incoming.length})</h3>
                  {!incoming.length ? <div className="faint" style={{ fontSize: 12 }}>No incoming edges</div> : (
                    <div className="xlist" style={{ maxHeight: 360 }}>
                      {incoming.slice(0, 300).map((e, i) => {
                        const src = nodeById.get(e.from);
                        if (!src) return null;
                        return (
                          <div key={i} className="xitem" onClick={() => setSelId(src.id)} onDoubleClick={() => openNode(src, true)}>
                            <span style={{ fontSize: 10.5, color: KIND_COLOR[src.kind], width: 70, flex: 'none' }}>{src.kind}</span>
                            <span className="n" style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }}>{src.label}</span>
                            <span className="faint" style={{ marginLeft: 'auto', fontSize: 10.5 }}>{e.kind}</span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                <div className="box" style={{ padding: 12 }}>
                  <h3>Outgoing ({outgoing.length})</h3>
                  {!outgoing.length ? <div className="faint" style={{ fontSize: 12 }}>No outgoing edges</div> : (
                    <div className="xlist" style={{ maxHeight: 360 }}>
                      {outgoing.slice(0, 300).map((e, i) => {
                        const dst = nodeById.get(e.to);
                        if (!dst) return null;
                        return (
                          <div key={i} className="xitem" onClick={() => setSelId(dst.id)} onDoubleClick={() => openNode(dst, true)}>
                            <span className="faint" style={{ fontSize: 10.5, width: 98, flex: 'none' }}>{e.kind}</span>
                            <span className="n" style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }}>{dst.label}</span>
                            <span style={{ marginLeft: 'auto', fontSize: 10.5, color: KIND_COLOR[dst.kind] }}>{dst.kind}</span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
