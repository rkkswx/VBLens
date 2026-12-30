import { useEffect, useState } from 'react';
import { rpc } from '../rpc';
import type { ExecutionState, SimValue } from '../types';
import { I } from '../icons';

const hx = (v: number) => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');

function fmtVal(v: SimValue | undefined): string {
  if (!v) return '<undefined>';
  if (v.kind === 'int') return `${v.value} (0x${(Number(v.value) >>> 0).toString(16).toUpperCase()})`;
  if (v.kind === 'float') return String(v.value);
  if (v.kind === 'str') return JSON.stringify(String(v.value ?? ''));
  if (v.kind === 'bool') return v.value ? 'True (-1)' : 'False (0)';
  if (v.kind === 'empty') return 'Empty';
  if (v.kind === 'null') return 'Null';
  if (v.kind === 'nothing') return 'Nothing';
  if (v.kind === 'obj') return v.label ?? 'Object';
  if (v.kind === 'ref') return `&${v.label ?? `bp${v.refOff}`}`;
  return `<sym: ${v.label ?? '?'}>`;
}

interface ProcSummary { va: number; name: string; fullName: string; size: number; insns: number }
interface InsnRow { va: number; off: number; mn: string; ops: string }

export function PCodeTracerView({ fileName, say }: { fileName: string; say: (m: string, err?: boolean) => void }) {
  const [procs, setProcs] = useState<ProcSummary[]>([]);
  const [selectedVA, setSelectedVA] = useState<number>(0);
  const [insns, setInsns] = useState<InsnRow[]>([]);
  const [state, setState] = useState<ExecutionState | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    rpc.call<ProcSummary[]>('pcodeProcsList', []).then(list => {
      setProcs(list);
      if (list.length) setSelectedVA(list[0].va);
    }).catch(e => say((e as Error).message, true)).finally(() => setLoading(false));
  }, [fileName]); // eslint-disable-line

  useEffect(() => {
    if (!selectedVA) { setInsns([]); setState(null); return; }
    Promise.all([
      rpc.call<InsnRow[]>('pcodeProcInsns', [selectedVA]),
      rpc.call<ExecutionState>('traceStart', [selectedVA, { maxSteps: 5000 }]),
    ]).then(([rows, st]) => { setInsns(rows); setState(st); }).catch(e => say((e as Error).message, true));
  }, [selectedVA]); // eslint-disable-line

  const step = async (mode: 'into' | 'over' | 'continue' | 'reset') => {
    try { setState(await rpc.call<ExecutionState>('traceStep', [mode])); }
    catch (e) { say((e as Error).message, true); }
  };

  const toggleBp = async (va: number) => {
    try { setState(await rpc.call<ExecutionState>('traceBreakpoint', [va])); }
    catch (e) { say((e as Error).message, true); }
  };

  const exportTrace = async () => {
    try {
      const json = await rpc.call<string>('traceExport', []);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
      a.download = `${fileName.replace(/\.\w+$/, '')}_pcode_trace.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      say(`Exported ${a.download}`);
    } catch (e) { say((e as Error).message, true); }
  };

  if (loading) return <div className="empty">Loading P-Code procedures…</div>;
  if (!procs.length) {
    return (
      <div className="empty" data-testid="pcode-tracer-empty">
        <div style={{ maxWidth: 480, textAlign: 'center', lineHeight: 1.6 }}>
          <b>No P-Code procedures in this binary</b>
          <div className="muted" style={{ marginTop: 6, fontSize: 12.5 }}>
            <b>{fileName}</b> is compiled to Native x86 code. The safe internal P-Code Tracing Simulator operates on VB5/VB6 P-Code executables without ever executing the target binary.
          </div>
        </div>
      </div>
    );
  }

  const bps = new Set(state?.breakpoints ?? []);
  const statusColor = state?.status === 'ERROR' || state?.status === 'UNSUPPORTED' ? '#ff6b7a' : state?.status === 'BREAKPOINT' ? '#f5b84a' : state?.status === 'FINISHED' ? 'var(--ok)' : '#7cb5ff';

  return (
    <div className="tbl-wrap" data-testid="pcode-tracer">
      <div className="tbl-tools" style={{ gap: 8, flexWrap: 'wrap', height: 'auto', padding: '8px 12px' }}>
        <select className="btn sm" style={{ maxWidth: 280 }} value={selectedVA} onChange={e => setSelectedVA(Number(e.target.value))}>
          {procs.map(p => <option key={p.va} value={p.va}>{p.fullName} ({p.insns} insns)</option>)}
        </select>
        <button className="btn sm" onClick={() => step('into')} title="Execute one P-Code instruction">Step Into</button>
        <button className="btn sm" onClick={() => step('over')} title="Step over nested P-Code calls">Step Over</button>
        <button className="btn sm" onClick={() => step('continue')} title="Run until breakpoint, return, or step limit">Continue</button>
        <button className="btn sm ghost" onClick={() => step('reset')} title="Reset simulator state">Reset</button>
        <div className="spacer" />
        {state && (
          <>
            <span className="chip" style={{ color: statusColor, borderColor: statusColor }}>{state.status}</span>
            <span className="muted" style={{ fontSize: 11.5 }}>Step {state.stepCount}/{state.maxSteps}</span>
          </>
        )}
        <button className="btn sm" onClick={exportTrace}><I.download size={12} /> Trace JSON</button>
      </div>

      <div style={{ flex: 1, minHeight: 0, display: 'grid', gridTemplateColumns: '1.25fr 1fr', overflow: 'hidden' }}>
        {/* Left: P-Code instructions with breakpoints */}
        <div style={{ borderRight: '1px solid var(--border)', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
          <div className="tbl-head">
            <span style={{ width: 22, flex: 'none' }}>BP</span>
            <span style={{ width: 88, flex: 'none' }}>VA</span>
            <span style={{ width: 150, flex: 'none' }}>Opcode</span>
            <span style={{ flex: 1 }}>Operands</span>
          </div>
          <div style={{ flex: 1, overflow: 'auto', fontFamily: 'var(--mono)', fontSize: 12 }}>
            {insns.map((ins, i) => {
              const cur = state && state.procVA === selectedVA && state.insnIndex === i;
              const bp = bps.has(ins.va >>> 0);
              return (
                <div key={ins.va + ':' + i}
                  style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '3px 12px', background: cur ? 'rgba(139,108,255,.22)' : undefined, borderLeft: cur ? '3px solid #8b6cff' : '3px solid transparent' }}>
                  <span style={{ width: 18, flex: 'none', cursor: 'pointer', color: bp ? '#ff6b7a' : 'var(--faint)', textAlign: 'center' }}
                    title="Toggle breakpoint" onClick={() => toggleBp(ins.va)}>{bp ? '●' : '○'}</span>
                  <span className="faint" style={{ width: 88, flex: 'none' }}>{hx(ins.va)}</span>
                  <span style={{ width: 150, flex: 'none', color: '#7cb5ff' }}>{ins.mn}</span>
                  <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ins.ops}</span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Stack, Locals, Args, Call Stack, History */}
        <div style={{ display: 'flex', flexDirection: 'column', minHeight: 0, overflow: 'auto', padding: 10, gap: 10 }}>
          {state?.unsupportedOpcodes.length ? (
            <div className="err-banner" style={{ margin: 0 }}>
              Unsupported opcodes encountered: <b>{state.unsupportedOpcodes.join(', ')}</b>
            </div>
          ) : null}
          <div className="box" style={{ padding: 10 }}>
            <h3 style={{ marginBottom: 6 }}>Evaluation Stack ({state?.stack.length ?? 0})</h3>
            {!state?.stack.length ? <div className="faint" style={{ fontSize: 11.5 }}>Empty</div> : (
              <div style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }}>
                {[...state.stack].reverse().map((v, i) => <div key={i}><span className="faint">[{state.stack.length - 1 - i}]</span> {fmtVal(v)}</div>)}
              </div>
            )}
          </div>
          <div className="box" style={{ padding: 10 }}>
            <h3 style={{ marginBottom: 6 }}>Locals &amp; Arguments</h3>
            <table className="props"><tbody>
              {Object.entries(state?.args ?? {}).map(([k, v]) => <tr key={'a:' + k}><td>{k} (arg)</td><td>{fmtVal(v)}</td></tr>)}
              {Object.entries(state?.locals ?? {}).map(([k, v]) => <tr key={'l:' + k}><td>{k}</td><td>{fmtVal(v)}</td></tr>)}
              {!Object.keys(state?.args ?? {}).length && !Object.keys(state?.locals ?? {}).length && (
                <tr><td colSpan={2} className="faint">No frame variables written yet</td></tr>
              )}
            </tbody></table>
          </div>
          <div className="box" style={{ padding: 10, flex: 1, minHeight: 140, display: 'flex', flexDirection: 'column' }}>
            <h3 style={{ marginBottom: 6 }}>Trace History ({state?.history.length ?? 0})</h3>
            <div style={{ flex: 1, overflow: 'auto', fontFamily: 'var(--mono)', fontSize: 11 }}>
              {[...(state?.history ?? [])].reverse().slice(0, 200).map(h => (
                <div key={h.step} style={{ padding: '2px 0', borderBottom: '1px solid var(--border)' }}>
                  <span className="faint">#{h.step}</span> <span style={{ color: '#7cb5ff' }}>{h.mn}</span> {h.ops}
                  {h.note && <span className="muted"> — {h.note}</span>}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
