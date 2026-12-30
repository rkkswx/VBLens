import { useEffect, useMemo, useState } from 'react';
import { rpc } from '../rpc';
import type { ResourcePreviewPayload, UnifiedResourceItem } from '../types';
import { I } from '../icons';

const hx = (v: number) => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');

function hexDump(bytes: Uint8Array, limit = 512): string {
  const n = Math.min(bytes.length, limit);
  const lines: string[] = [];
  for (let i = 0; i < n; i += 16) {
    const slice = bytes.subarray(i, Math.min(i + 16, n));
    const hexPart = [...slice].map(b => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
    const ascPart = [...slice].map(b => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.')).join('');
    lines.push(`${i.toString(16).padStart(6, '0')}  ${hexPart}  ${ascPart}`);
  }
  if (bytes.length > limit) lines.push(`… (${(bytes.length - limit).toLocaleString()} more bytes)`);
  return lines.join('\n');
}

export interface ResourceExplorerViewProps {
  items: UnifiedResourceItem[];
  onOpenFormControl: (obj: number, sel?: string) => void;
  onOpenHex: (va: number) => void;
  say: (m: string, err?: boolean) => void;
}

export function ResourceExplorerView({ items, onOpenFormControl, onOpenHex, say }: ResourceExplorerViewProps) {
  const [q, setQ] = useState('');
  const [src, setSrc] = useState<string>('ALL');
  const [selId, setSelId] = useState<string | undefined>(() => items[0]?.id);
  const [payload, setPayload] = useState<ResourcePreviewPayload | undefined>();
  const [imgUrl, setImgUrl] = useState<string | undefined>();

  const filtered = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return items.filter(it => {
      if (src !== 'ALL' && it.source !== src) return false;
      if (ql && !it.name.toLowerCase().includes(ql) && !it.type.toLowerCase().includes(ql) && !(it.owner ?? '').toLowerCase().includes(ql)) return false;
      return true;
    });
  }, [items, q, src]);

  useEffect(() => {
    if (!selId) { setPayload(undefined); return; }
    let cancelled = false;
    rpc.call<ResourcePreviewPayload | undefined>('resourcePayload', [selId]).then(p => {
      if (!cancelled) setPayload(p);
    }).catch(e => { if (!cancelled) say((e as Error).message, true); });
    return () => { cancelled = true; };
  }, [selId]); // eslint-disable-line

  useEffect(() => {
    if (!payload || payload.item.previewKind !== 'image' || !payload.bytes.length) { setImgUrl(undefined); return; }
    const u = URL.createObjectURL(new Blob([payload.bytes as BlobPart], { type: payload.item.mime }));
    setImgUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [payload]);

  const download = () => {
    if (!payload) return;
    const u = URL.createObjectURL(new Blob([payload.bytes as BlobPart], { type: payload.item.mime }));
    const a = document.createElement('a');
    a.href = u;
    a.download = payload.fileName;
    a.click();
    setTimeout(() => URL.revokeObjectURL(u), 5000);
    say(`Exported ${payload.fileName}`);
  };

  return (
    <div className="tbl-wrap" data-testid="resource-explorer">
      <div className="tbl-tools" style={{ gap: 8, flexWrap: 'wrap', height: 'auto', padding: '8px 12px' }}>
        <div className="filter" style={{ margin: 0, width: 220 }}>
          <I.search size={13} color="#7f8aa0" />
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="Filter resources, forms, types…" />
          {q && <span style={{ cursor: 'pointer', color: 'var(--muted)' }} onClick={() => setQ('')}><I.x size={12} /></span>}
        </div>
        <select className="btn sm" value={src} onChange={e => setSrc(e.target.value)}>
          <option value="ALL">All sources ({items.length})</option>
          <option value="pe_rsrc">PE .rsrc ({items.filter(x => x.source === 'pe_rsrc').length})</option>
          <option value="form_frx">Form .frx/.ctx ({items.filter(x => x.source === 'form_frx').length})</option>
        </select>
        <div className="spacer" />
        <span className="muted" style={{ fontSize: 11.5 }}>{filtered.length} resources</span>
      </div>

      <div style={{ flex: 1, minHeight: 0, display: 'grid', gridTemplateColumns: '360px 1fr', overflow: 'hidden' }}>
        <div style={{ borderRight: '1px solid var(--border)', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
          <div className="tbl-head">
            <span style={{ width: 62, flex: 'none' }}>Source</span>
            <span style={{ flex: 1 }}>Resource</span>
            <span style={{ width: 68, flex: 'none', textAlign: 'right' }}>Size</span>
          </div>
          <div style={{ flex: 1, overflow: 'auto' }}>
            {filtered.map(it => (
              <div key={it.id} className="xitem"
                style={{ padding: '4px 10px', borderBottom: '1px solid var(--border)', borderRadius: 0, background: selId === it.id ? 'var(--sel)' : undefined }}
                onClick={() => setSelId(it.id)}>
                <span style={{ width: 62, flex: 'none', fontSize: 10.5, color: it.source === 'pe_rsrc' ? '#7cb5ff' : '#9ee86f' }}>
                  {it.source === 'pe_rsrc' ? 'PE' : 'FRX'}
                </span>
                <span className="n" style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }} title={it.name}>{it.name}</span>
                {!it.valid && <span className="dlayer-tag" title={it.diagnostic}>err</span>}
                <span className="faint" style={{ width: 68, flex: 'none', textAlign: 'right', fontFamily: 'var(--mono)', fontSize: 10.5 }}>
                  {it.size.toLocaleString()} B
                </span>
              </div>
            ))}
          </div>
        </div>

        <div style={{ overflow: 'auto', padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
          {!payload ? <div className="muted">Select a resource to preview and export.</div> : (
            <>
              <div className="box" style={{ padding: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <b style={{ fontFamily: 'var(--mono)', fontSize: 13.5 }}>{payload.item.name}</b>
                  <span className="chip">{payload.item.mime}</span>
                  <div className="spacer" />
                  {payload.item.ownerObj !== undefined && (
                    <button className="btn sm" onClick={() => onOpenFormControl(payload.item.ownerObj!, payload.item.ownerControl)}>Open in Form Designer</button>
                  )}
                  {payload.item.va > 0 && (
                    <button className="btn sm ghost" onClick={() => onOpenHex(payload.item.va)}>View Hex</button>
                  )}
                  <button className="btn sm" onClick={download}><I.download size={12} /> Export ({payload.fileName})</button>
                </div>
                <div className="kv" style={{ marginTop: 10, gridTemplateColumns: '100px 1fr 100px 1fr' }}>
                  <span className="k">VA</span><span className="v">{hx(payload.item.va)}</span>
                  <span className="k">File Offset</span><span className="v">{payload.item.fileOffset >= 0 ? hx(payload.item.fileOffset) : '(unmapped)'}</span>
                  <span className="k">Size</span><span className="v">{payload.item.size.toLocaleString()} bytes</span>
                  <span className="k">Integrity</span><span className="v" style={{ color: payload.item.valid ? 'var(--ok)' : '#ff6b7a' }}>{payload.item.valid ? 'Valid bounds' : payload.item.diagnostic}</span>
                </div>
              </div>

              <div className="box" style={{ padding: 14, flex: 1, display: 'flex', flexDirection: 'column' }}>
                <h3>Preview</h3>
                {payload.item.previewKind === 'image' && imgUrl ? (
                  <div style={{ flex: 1, display: 'grid', placeItems: 'center', padding: 16, borderRadius: 8, background: 'repeating-conic-gradient(#1c2230 0 25%, #273044 0 50%) 50% / 14px 14px' }}>
                    <img src={imgUrl} alt={payload.item.name} style={{ maxWidth: '100%', maxHeight: 360, objectFit: 'contain' }} />
                  </div>
                ) : payload.textPreview !== undefined ? (
                  <pre style={{ margin: 0, fontFamily: 'var(--mono)', fontSize: 12, whiteSpace: 'pre-wrap', overflow: 'auto', color: '#cfe3ff' }}>{payload.textPreview}</pre>
                ) : (
                  <pre style={{ margin: 0, fontFamily: 'var(--mono)', fontSize: 11.5, overflow: 'auto', color: '#c0c9d9' }}>{hexDump(payload.bytes)}</pre>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
