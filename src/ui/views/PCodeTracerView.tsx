import { useEffect, useMemo, useState } from 'react';
import { rpc } from '../rpc';
import type { ExecutionState, NativeInsnRow, NativeSymState, SimValue, SymVal } from '../types';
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

function fmtSym(v: SymVal | undefined): string {
  if (!v) return '?';
  if (v.kind === 'const') return `${v.value} (0x${((v.value ?? 0) >>> 0).toString(16).toUpperCase()})`;
  if (v.kind === 'str') return `${JSON.stringify(v.text ?? '')} @ ${hx(v.va ?? 0)}`;
  return v.expr ?? '?';
}

interface ProcSummary { va: number; name: string; fullName: string; size: number; insns: number }
interface NativeProcSummary { va: number; name: string; fullName: string; size: number }
interface InsnRow { va: number; off: number; mn: string; ops: string }

export function PCodeTracerView({ fileName, say }: { fileName: string; say: (m: string, err?: boolean) => void }) {
  const [mode, setMode] = useState<'loading' | 'pcode' | 'native' | 'empty'>('loading');
  const [procs, setProcs] = useState<ProcSummary[]>([]);
  const [nativeProcs, setNativeProcs] = useState<NativeProcSummary[]>([]);
  const [procFilter, setProcFilter] = useState('');
  const [selectedVA, setSelectedVA] = useState<number>(0);

  // P-Code state
  const [insns, setInsns] = useState<InsnRow[]>([]);
  const [state, setState] = useState<ExecutionState | null>(null);

  // Native x86 symbolic state
  const [nativeRows, setNativeRows] = useState<NativeInsnRow[]>([]);
  const [nativeState, setNativeState] = useState<NativeSymState | null>(null);

  useEffect(() => {
    setMode('loading');
    setSelectedVA(0);
    setInsns([]);
    setState(null);
    setNativeRows([]);
    setNativeState(null);
    Promise.all([
      rpc.call<ProcSummary[]>('pcodeProcsList', []),
      rpc.call<NativeProcSummary[]>('nativeProcsList', []),
    ]).then(([pcList, natList]) => {
      setProcs(pcList);
      setNativeProcs(natList);
      if (pcList.length) {
        setMode('pcode');
        setSelectedVA(pcList[0].va);
      } else if (natList.length) {
        setMode('native');
        setSelectedVA(natList[0].va);
      } else {
        setMode('empty');
      }
    }).catch(e => { say((e as Error).message, true); setMode('empty'); });
  }, [fileName]); // eslint-disable-line

  useEffect(() => {
    if (!selectedVA || mode === 'loading' || mode === 'empty') return;
    if (mode === 'pcode') {
      Promise.all([
        rpc.call<InsnRow[]>('pcodeProcInsns', [selectedVA]),
        rpc.call<ExecutionState>('traceStart', [selectedVA, { maxSteps: 5000 }]),
      ]).then(([rows, st]) => { setInsns(rows); setState(st); }).catch(e => say((e as Error).message, true));
    } else if (mode === 'native') {
      rpc.call<{ rows: NativeInsnRow[]; state: NativeSymState }>('nativeTraceStart', [selectedVA, { maxSteps: 2000 }])
        .then(res => { setNativeRows(res.rows); setNativeState(res.state); })
        .catch(e => say((e as Error).message, true));
    }
  }, [selectedVA, mode]); // eslint-disable-line

  const filteredNativeProcs = useMemo(() => {
    const q = procFilter.trim().toLowerCase();
    if (!q) return nativeProcs.slice(0, 400);
    return nativeProcs.filter(p => p.fullName.toLowerCase().includes(q) || hx(p.va).toLowerCase().includes(q)).slice(0, 400);
  }, [nativeProcs, procFilter]);

  const stepPCode = async (m: 'into' | 'over' | 'continue' | 'reset') => {
    try { setState(await rpc.call<ExecutionState>('traceStep', [m])); }
    catch (e) { say((e as Error).message, true); }
  };

  const togglePCodeBp = async (va: number) => {
    try { setState(await rpc.call<ExecutionState>('traceBreakpoint', [va])); }
    catch (e) { say((e as Error).message, true); }
  };

  const stepNative = async (m: 'into' | 'continue' | 'reset') => {
    try { setNativeState(await rpc.call<NativeSymState>('nativeTraceStep', [m])); }
    catch (e) { say((e as Error).message, true); }
  };

  const toggleNativeBp = async (va: number) => {
    try { setNativeState(await rpc.call<NativeSymState>('nativeTraceBreakpoint', [va])); }
    catch (e) { say((e as Error).message, true); }
  };

  const setBranchOverride = async (va: number, take: boolean | null) => {
    try {
      setNativeState(await rpc.call<NativeSymState>('nativeTraceBranch', [va, take]));
      say(take === null ? `Cleared branch override at ${hx(va)}` : `Branch ${hx(va)} forced to ${take ? 'TAKE' : 'SKIP'} (click Reset + Continue to re-run)`);
    } catch (e) { say((e as Error).message, true); }
  };

  const exportTrace = async () => {
    try {
      const json = await rpc.call<string>(mode === 'native' ? 'nativeTraceExport' : 'traceExport', []);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
      a.download = `${fileName.replace(/\.\w+$/, '')}_${mode === 'native' ? 'x86_symbolic' : 'pcode'}_trace.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      say(`Exported ${a.download}`);
    } catch (e) { say((e as Error).message, true); }
  };

  if (mode === 'loading') return <div className="empty">Loading procedures…</div>;
  if (mode === 'empty') {
    return (
      <div className="empty" data-testid="pcode-tracer-empty">
        No traceable P-Code or Native x86 procedures were found in <b>{fileName}</b>.
      </div>
    );
  }

  // --- Native x86 Symbolic Execution Tracer UI --------------------------------------------
  if (mode === 'native') {
    const bps = new Set(nativeState?.breakpoints ?? []);
    const st = nativeState?.status;
    const statusColor = st === 'ERROR' || st === 'STEP_LIMIT' ? '#ff6b7a' : st === 'BREAKPOINT' ? '#f5b84a' : st === 'FINISHED' ? 'var(--ok)' : '#7cb5ff';
    const regNames = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi'] as const;

    return (
      <div className="tbl-wrap" data-testid="native-symbolic-tracer">
        <div className="tbl-tools" style={{ gap: 8, flexWrap: 'wrap', height: 'auto', padding: '8px 12px' }}>
          <span className="chip" style={{ color: '#c4b5fd', borderColor: '#8b6cff' }}>x86 Symbolic</span>
          <input
            className="search-in"
            style={{ width: 170 }}
            placeholder="Filter procedure…"
            value={procFilter}
            onChange={e => setProcFilter(e.target.value)}
          />
          <select className="btn sm" style={{ maxWidth: 280 }} value={selectedVA} onChange={e => setSelectedVA(Number(e.target.value))}>
            {filteredNativeProcs.map(p => <option key={p.va} value={p.va}>{p.fullName} ({p.size} B)</option>)}
          </select>
          <button className="btn sm" onClick={() => stepNative('into')} title="Symbolically execute one x86 instruction">Step Into</button>
          <button className="btn sm" onClick={() => stepNative('continue')} title="Run until breakpoint, return, or step limit">Continue</button>
          <button className="btn sm ghost" onClick={() => stepNative('reset')} title="Reset symbolic register and stack state">Reset</button>
          <div className="spacer" />
          {nativeState && (
            <>
              <span className="chip" style={{ color: statusColor, borderColor: statusColor }}>{nativeState.status}</span>
              <span className="muted" style={{ fontSize: 11.5 }}>Step {nativeState.stepCount}/{nativeState.maxSteps}</span>
            </>
          )}
          <button className="btn sm" onClick={exportTrace}><I.download size={12} /> Trace JSON</button>
        </div>

        <div style={{ flex: 1, minHeight: 0, display: 'grid', gridTemplateColumns: '1.25fr 1fr', overflow: 'hidden' }}>
          {/* Left: x86 Disassembly with EIP & Breakpoints */}
          <div style={{ borderRight: '1px solid var(--border)', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
            <div className="tbl-head">
              <span style={{ width: 22, flex: 'none' }}>BP</span>
              <span style={{ width: 88, flex: 'none' }}>VA</span>
              <span style={{ width: 115, flex: 'none' }}>Bytes</span>
              <span style={{ flex: 1 }}>Instruction</span>
            </div>
            <div style={{ flex: 1, overflow: 'auto', fontFamily: 'var(--mono)', fontSize: 12 }}>
              {nativeRows.map((ins, i) => {
                const cur = nativeState && nativeState.procVA === selectedVA && nativeState.insnIndex === i;
                const bp = bps.has(ins.va >>> 0);
                return (
                  <div key={ins.va + ':' + i}
                    style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '3px 12px', background: cur ? 'rgba(139,108,255,.22)' : undefined, borderLeft: cur ? '3px solid #8b6cff' : '3px solid transparent' }}>
                    <span style={{ width: 18, flex: 'none', cursor: 'pointer', color: bp ? '#ff6b7a' : 'var(--faint)', textAlign: 'center' }}
                      title="Toggle breakpoint" onClick={() => toggleNativeBp(ins.va)}>{bp ? '●' : '○'}</span>
                    <span className="faint" style={{ width: 88, flex: 'none' }}>{hx(ins.va)}</span>
                    <span className="faint" style={{ width: 115, flex: 'none', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: 11 }}>{ins.bytes}</span>
                    <span style={{ flex: 1, color: ins.mn.startsWith('j') ? '#f5b84a' : ins.mn === 'call' ? '#7cb5ff' : undefined, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ins.text}</span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right: Symbolic Registers, Flags, Stack/Frame, Branch Conditions, History */}
          <div style={{ display: 'flex', flexDirection: 'column', minHeight: 0, overflow: 'auto', padding: 10, gap: 10 }}>
            {nativeState?.unsupportedMnemonics.length ? (
              <div className="err-banner" style={{ margin: 0 }}>
                Unsupported x86 opcodes preserved as no-op: <b>{nativeState.unsupportedMnemonics.join(', ')}</b>
              </div>
            ) : null}

            <div className="box" style={{ padding: 10 }}>
              <h3 style={{ marginBottom: 6 }}>IA-32 Registers (Static Symbolic)</h3>
              <table className="props"><tbody>
                {regNames.map(r => (
                  <tr key={r}>
                    <td style={{ width: 52, textTransform: 'uppercase', color: '#7cb5ff' }}>{r}</td>
                    <td style={{ fontFamily: 'var(--mono)', fontSize: 11.5 }}>{fmtSym(nativeState?.regs[r])}</td>
                  </tr>
                ))}
              </tbody></table>
            </div>

            <div className="box" style={{ padding: 10 }}>
              <h3 style={{ marginBottom: 6 }}>CPU Flags &amp; Last Compare</h3>
              <div style={{ fontFamily: 'var(--mono)', fontSize: 11.5, display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                <span>ZF: <b>{String(nativeState?.flags.zf ?? '?')}</b></span>
                <span>SF: <b>{String(nativeState?.flags.sf ?? '?')}</b></span>
                <span>CF: <b>{String(nativeState?.flags.cf ?? '?')}</b></span>
              </div>
              {nativeState?.flags.lastCmp && (
                <div className="muted" style={{ fontFamily: 'var(--mono)', fontSize: 11, marginTop: 4 }}>
                  Last cmp/test: {nativeState.flags.lastCmp}
                </div>
              )}
            </div>

            <div className="box" style={{ padding: 10 }}>
              <h3 style={{ marginBottom: 6 }}>Branch Conditions ({nativeState?.branchConditions.length ?? 0})</h3>
              {!nativeState?.branchConditions.length ? (
                <div className="faint" style={{ fontSize: 11.5 }}>No conditional branches evaluated yet</div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontFamily: 'var(--mono)', fontSize: 11 }}>
                  {nativeState.branchConditions.slice(-12).map((b, idx) => (
                    <div key={`${b.va}:${idx}`} style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', borderBottom: '1px solid var(--border)', paddingBottom: 4 }}>
                      <span className="faint">{hx(b.va)}</span>
                      <span style={{ color: '#f5b84a' }}>{b.cond}</span>
                      <span className="chip">{b.decision}</span>
                      <div className="spacer" />
                      <button className="btn sm ghost" onClick={() => setBranchOverride(b.va, true)}>Force Take</button>
                      <button className="btn sm ghost" onClick={() => setBranchOverride(b.va, false)}>Force Skip</button>
                      <button className="btn sm ghost" onClick={() => setBranchOverride(b.va, null)}>Auto</button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="box" style={{ padding: 10 }}>
              <h3 style={{ marginBottom: 6 }}>Stack &amp; Frame Slots ({nativeState?.stackSlots.length ?? 0})</h3>
              <table className="props"><tbody>
                {(nativeState?.stackSlots ?? []).slice(0, 32).map(s => (
                  <tr key={s.slot}>
                    <td style={{ fontFamily: 'var(--mono)', fontSize: 11 }}>{s.slot}</td>
                    <td style={{ fontFamily: 'var(--mono)', fontSize: 11 }}>{fmtSym(s.val)}</td>
                  </tr>
                ))}
                {!nativeState?.stackSlots.length && (
                  <tr><td colSpan={2} className="faint">No stack or local frame slots written yet</td></tr>
                )}
              </tbody></table>
            </div>

            <div className="box" style={{ padding: 10, flex: 1, minHeight: 140, display: 'flex', flexDirection: 'column' }}>
              <h3 style={{ marginBottom: 6 }}>Trace History ({nativeState?.history.length ?? 0})</h3>
              <div style={{ flex: 1, overflow: 'auto', fontFamily: 'var(--mono)', fontSize: 11 }}>
                {[...(nativeState?.history ?? [])].reverse().slice(0, 200).map(h => (
                  <div key={h.step} style={{ padding: '2px 0', borderBottom: '1px solid var(--border)' }}>
                    <span className="faint">#{h.step}</span> <span style={{ color: '#7cb5ff' }}>{h.text}</span>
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

  // --- P-Code Tracing Simulator UI --------------------------------------------------------
  const bps = new Set(state?.breakpoints ?? []);
  const statusColor = state?.status === 'ERROR' || state?.status === 'UNSUPPORTED' ? '#ff6b7a' : state?.status === 'BREAKPOINT' ? '#f5b84a' : state?.status === 'FINISHED' ? 'var(--ok)' : '#7cb5ff';

  return (
    <div className="tbl-wrap" data-testid="pcode-tracer">
      <div className="tbl-tools" style={{ gap: 8, flexWrap: 'wrap', height: 'auto', padding: '8px 12px' }}>
        <span className="chip" style={{ color: '#7cb5ff', borderColor: '#7cb5ff' }}>P-Code Sim</span>
        <select className="btn sm" style={{ maxWidth: 280 }} value={selectedVA} onChange={e => setSelectedVA(Number(e.target.value))}>
          {procs.map(p => <option key={p.va} value={p.va}>{p.fullName} ({p.insns} insns)</option>)}
        </select>
        <button className="btn sm" onClick={() => stepPCode('into')} title="Execute one P-Code instruction">Step Into</button>
        <button className="btn sm" onClick={() => stepPCode('over')} title="Step over nested P-Code calls">Step Over</button>
        <button className="btn sm" onClick={() => stepPCode('continue')} title="Run until breakpoint, return, or step limit">Continue</button>
        <button className="btn sm ghost" onClick={() => stepPCode('reset')} title="Reset simulator state">Reset</button>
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
                    title="Toggle breakpoint" onClick={() => togglePCodeBp(ins.va)}>{bp ? '●' : '○'}</span>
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
