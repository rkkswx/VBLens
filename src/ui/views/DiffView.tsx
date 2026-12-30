import { useState } from 'react';
import { rpc } from '../rpc';
import type { BinaryDiffReport } from '../types';
import { I } from '../icons';

const hx = (v: number) => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');

export function DiffView({ baseFileName, onNavigateVA, say }: { baseFileName: string; onNavigateVA: (va: number, newTab?: boolean) => void; say: (m: string, err?: boolean) => void }) {
  const [report, setReport] = useState<BinaryDiffReport | undefined>();
  const [busy, setBusy] = useState(false);
  const [section, setSection] = useState<'procs' | 'controls' | 'deps' | 'resources' | 'strings'>('procs');

  const pickTarget = () => {
    const inp = document.createElement('input');
    inp.type = 'file';
    inp.accept = '.exe,.dll,.ocx';
    inp.onchange = async () => {
      const f = inp.files?.[0];
      if (!f) return;
      setBusy(true);
      try {
        const bytes = new Uint8Array(await f.arrayBuffer());
        const rep = await rpc.call<BinaryDiffReport>('compareWithBytes', [bytes, f.name]);
        setReport(rep);
        say(`Compared ${baseFileName} vs ${f.name}`);
      } catch (e) {
        say('Diff failed: ' + (e as Error).message, true);
      } finally {
        setBusy(false);
      }
    };
    inp.click();
  };

  const exportJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${report.base.fileName}_vs_${report.target.fileName}_diff.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    say(`Exported ${a.download}`);
  };

  return (
    <div className="tbl-wrap" data-testid="binary-diff">
      <div className="tbl-tools" style={{ gap: 8, flexWrap: 'wrap', height: 'auto', padding: '8px 12px' }}>
        <span className="muted" style={{ fontSize: 12 }}>Base: <b style={{ color: 'var(--text)' }}>{baseFileName}</b></span>
        <button className="btn sm primary" onClick={pickTarget} disabled={busy}>
          <I.upload size={12} /> {busy ? 'Comparing…' : 'Select second binary to compare…'}
        </button>
        {report && (
          <>
            <span className="muted" style={{ fontSize: 12 }}>vs <b style={{ color: 'var(--text)' }}>{report.target.fileName}</b></span>
            {report.identicalBinary && <span className="chip" style={{ color: 'var(--ok)' }}>Identical SHA-256</span>}
            <div className="spacer" />
            <div className="seg">
              <button className={section === 'procs' ? 'on' : ''} onClick={() => setSection('procs')}>Procedures ({report.procedures.added.length + report.procedures.removed.length + report.procedures.modified.length})</button>
              <button className={section === 'controls' ? 'on' : ''} onClick={() => setSection('controls')}>Controls ({report.controls.added.length + report.controls.removed.length + report.controls.modified.length})</button>
              <button className={section === 'deps' ? 'on' : ''} onClick={() => setSection('deps')}>Deps ({report.dependencies.added.length + report.dependencies.removed.length})</button>
              <button className={section === 'resources' ? 'on' : ''} onClick={() => setSection('resources')}>Resources ({report.resources.added.length + report.resources.removed.length + report.resources.modified.length})</button>
              <button className={section === 'strings' ? 'on' : ''} onClick={() => setSection('strings')}>Strings ({report.strings.addedCount + report.strings.removedCount})</button>
            </div>
            <button className="btn sm" onClick={exportJson}><I.download size={12} /> Diff JSON</button>
          </>
        )}
      </div>

      {!report ? (
        <div className="empty">
          <div style={{ textAlign: 'center', maxWidth: 460, lineHeight: 1.6 }}>
            <b>Semantic Binary &amp; Procedure Diff</b>
            <div className="muted" style={{ marginTop: 6, fontSize: 12.5 }}>
              Select another VB5/VB6 executable to compare procedures, event bindings, forms/controls, dependencies, resources, and strings semantically (independent of shifted addresses).
            </div>
          </div>
        </div>
      ) : (
        <div style={{ flex: 1, overflow: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div className="stats" style={{ margin: 0 }}>
            <div className="stat"><div className="n" style={{ color: 'var(--ok)' }}>+{report.procedures.added.length}</div><div className="l">Added Procs</div></div>
            <div className="stat"><div className="n" style={{ color: '#ff6b7a' }}>-{report.procedures.removed.length}</div><div className="l">Removed Procs</div></div>
            <div className="stat"><div className="n" style={{ color: '#f5b84a' }}>~{report.procedures.modified.length}</div><div className="l">Modified Procs</div></div>
            <div className="stat"><div className="n">{report.procedures.unchangedCount}</div><div className="l">Unchanged Procs</div></div>
            <div className="stat"><div className="n">{report.events.added.length + report.events.removed.length + report.events.modified.length}</div><div className="l">Changed Events</div></div>
          </div>

          {section === 'procs' && (
            <div className="box" style={{ padding: 12 }}>
              <h3>Procedures Diff</h3>
              {report.procedures.modified.map(m => (
                <div key={'m:' + m.key} className="xitem" onClick={() => onNavigateVA(m.baseVA, true)}>
                  <span style={{ color: '#f5b84a', width: 22, flex: 'none' }}>~</span>
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{m.key}</span>
                  {m.behavioralFlags.map(fl => <span key={fl} className="dlayer-tag" style={{ marginLeft: 4 }}>{fl}</span>)}
                  <span className="faint" style={{ marginLeft: 'auto', fontSize: 11 }}>{hx(m.baseVA)} → {hx(m.targetVA)} · {m.reasons.join(', ')}</span>
                </div>
              ))}
              {report.procedures.added.map(p => (
                <div key={'a:' + p.key} className="xitem">
                  <span style={{ color: 'var(--ok)', width: 22, flex: 'none' }}>+</span>
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{p.key}</span>
                  <span className="faint" style={{ marginLeft: 'auto', fontSize: 11 }}>{p.size} B ({p.kind})</span>
                </div>
              ))}
              {report.procedures.removed.map(p => (
                <div key={'r:' + p.key} className="xitem" onClick={() => onNavigateVA(p.va, true)}>
                  <span style={{ color: '#ff6b7a', width: 22, flex: 'none' }}>-</span>
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{p.key}</span>
                  <span className="faint" style={{ marginLeft: 'auto', fontSize: 11 }}>{hx(p.va)} · {p.size} B</span>
                </div>
              ))}
              {!report.procedures.added.length && !report.procedures.removed.length && !report.procedures.modified.length && (
                <div className="muted" style={{ fontSize: 12 }}>No procedure differences detected.</div>
              )}
            </div>
          )}

          {section === 'controls' && (
            <div className="box" style={{ padding: 12 }}>
              <h3>Forms &amp; Controls Diff</h3>
              {report.controls.modified.map(c => <div key={'cm:' + c.key} className="xitem"><span style={{ color: '#f5b84a', width: 20 }}>~</span><code>{c.key}</code><span className="faint" style={{ marginLeft: 'auto' }}>{c.detail}</span></div>)}
              {report.controls.added.map(k => <div key={'ca:' + k} className="xitem"><span style={{ color: 'var(--ok)', width: 20 }}>+</span><code>{k}</code></div>)}
              {report.controls.removed.map(k => <div key={'cr:' + k} className="xitem"><span style={{ color: '#ff6b7a', width: 20 }}>-</span><code>{k}</code></div>)}
              {!report.controls.added.length && !report.controls.removed.length && !report.controls.modified.length && <div className="muted" style={{ fontSize: 12 }}>No control differences detected.</div>}
            </div>
          )}

          {section === 'deps' && (
            <div className="box" style={{ padding: 12 }}>
              <h3>Dependencies Diff (Imports / Declares / OCX)</h3>
              {report.dependencies.added.map(d => <div key={'da:' + d} className="xitem"><span style={{ color: 'var(--ok)', width: 20 }}>+</span><code>{d}</code></div>)}
              {report.dependencies.removed.map(d => <div key={'dr:' + d} className="xitem"><span style={{ color: '#ff6b7a', width: 20 }}>-</span><code>{d}</code></div>)}
              {!report.dependencies.added.length && !report.dependencies.removed.length && <div className="muted" style={{ fontSize: 12 }}>No dependency differences detected.</div>}
            </div>
          )}

          {section === 'resources' && (
            <div className="box" style={{ padding: 12 }}>
              <h3>Resources Diff (PE .rsrc &amp; Form .frx)</h3>
              {report.resources.modified.map(r => <div key={'rm:' + r.key} className="xitem"><span style={{ color: '#f5b84a', width: 20 }}>~</span><code>{r.key}</code><span className="faint" style={{ marginLeft: 'auto' }}>Δ {r.sizeDelta > 0 ? '+' : ''}{r.sizeDelta} B</span></div>)}
              {report.resources.added.map(k => <div key={'ra:' + k} className="xitem"><span style={{ color: 'var(--ok)', width: 20 }}>+</span><code>{k}</code></div>)}
              {report.resources.removed.map(k => <div key={'rr:' + k} className="xitem"><span style={{ color: '#ff6b7a', width: 20 }}>-</span><code>{k}</code></div>)}
              {!report.resources.added.length && !report.resources.removed.length && !report.resources.modified.length && <div className="muted" style={{ fontSize: 12 }}>No resource differences detected.</div>}
            </div>
          )}

          {section === 'strings' && (
            <div className="box" style={{ padding: 12 }}>
              <h3>Strings Diff (+{report.strings.addedCount} / -{report.strings.removedCount})</h3>
              {report.strings.added.map((s, i) => <div key={'sa:' + i} className="xitem"><span style={{ color: 'var(--ok)', width: 20 }}>+</span><code style={{ color: 'var(--s-str)' }}>{JSON.stringify(s)}</code></div>)}
              {report.strings.removed.map((s, i) => <div key={'sr:' + i} className="xitem"><span style={{ color: '#ff6b7a', width: 20 }}>-</span><code style={{ color: 'var(--s-str)' }}>{JSON.stringify(s)}</code></div>)}
              {!report.strings.addedCount && !report.strings.removedCount && <div className="muted" style={{ fontSize: 12 }}>No string differences detected.</div>}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
