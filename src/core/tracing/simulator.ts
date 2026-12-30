// Safe internal P-Code tracing simulator (pure static interpreter).
// Never executes the target executable; external calls use explicit stubs and
// unsupported opcodes are reported explicitly without fabricating results.

import { hex } from '../pe/pe';
import type { PCodeProc, PInsn, POperand } from '../pcode/pcode';
import { vbRuntimeName } from '../decompiler/runtime';
import {
  formatSimValue,
  invokeRuntimeStub,
  simBool,
  simFloat,
  simInt,
  simStr,
  simSym,
  toBoolVal,
  toNumber,
  toStringVal,
  type SimValue,
} from './stubs';

export type SimStatus =
  | 'READY'
  | 'PAUSED'
  | 'BREAKPOINT'
  | 'FINISHED'
  | 'STEP_LIMIT'
  | 'UNSUPPORTED'
  | 'ERROR';

export interface TraceEntry {
  step: number;
  procVA: number;
  procName: string;
  va: number;
  off: number;
  mn: string;
  ops: string;
  stackDepth: number;
  status: 'OK' | 'BRANCH' | 'CALL' | 'STUB' | 'RETURN' | 'UNSUPPORTED' | 'ERROR';
  note?: string;
}

export interface CallStackFrameView {
  procVA: number;
  procName: string;
  insnIndex: number;
  va: number;
}

export interface ExecutionState {
  status: SimStatus;
  procVA: number;
  procName: string;
  insnIndex: number;
  currentVA: number;
  stepCount: number;
  maxSteps: number;
  stack: SimValue[];
  fpuStack: number[];
  locals: Record<string, SimValue>;
  args: Record<string, SimValue>;
  callStack: CallStackFrameView[];
  breakpoints: number[];
  history: TraceEntry[];
  unsupportedOpcodes: string[];
  error?: string;
}

interface InternalFrame {
  proc: PCodeProc;
  insnIndex: number;
  locals: Map<string, SimValue>;
  args: Map<string, SimValue>;
  gosubStack: number[];
}

export interface SimulatorOptions {
  maxSteps?: number;
  maxCallDepth?: number;
  maxHistory?: number;
  initialArgs?: Record<string, SimValue>;
  breakpoints?: number[];
}

const DEFAULT_MAX_STEPS = 5000;
const DEFAULT_MAX_CALL_DEPTH = 64;
const DEFAULT_MAX_HISTORY = 2000;

export class PCodeSimulator {
  private readonly procs: Map<number, PCodeProc>;
  private readonly entryVA: number;
  private readonly maxSteps: number;
  private readonly maxCallDepth: number;
  private readonly maxHistory: number;

  private status: SimStatus = 'READY';
  private stepCount = 0;
  private stack: SimValue[] = [];
  private fpuStack: number[] = [];
  private frames: InternalFrame[] = [];
  private lastLocals: Record<string, SimValue> = {};
  private lastArgs: Record<string, SimValue> = {};
  private breakpoints = new Set<number>();
  private history: TraceEntry[] = [];
  private unsupported = new Set<string>();
  private error?: string;

  constructor(procs: Map<number, PCodeProc>, entryVA: number, opts?: SimulatorOptions) {
    this.procs = procs;
    this.entryVA = entryVA;
    this.maxSteps = Math.max(1, Math.min(opts?.maxSteps ?? DEFAULT_MAX_STEPS, 100000));
    this.maxCallDepth = Math.max(1, Math.min(opts?.maxCallDepth ?? DEFAULT_MAX_CALL_DEPTH, 256));
    this.maxHistory = Math.max(100, Math.min(opts?.maxHistory ?? DEFAULT_MAX_HISTORY, 10000));
    for (const bp of opts?.breakpoints ?? []) this.breakpoints.add(bp >>> 0);
    this.reset(opts?.initialArgs);
  }

  reset(initialArgs?: Record<string, SimValue>): ExecutionState {
    this.stepCount = 0;
    this.stack = [];
    this.fpuStack = [];
    this.history = [];
    this.lastLocals = {};
    this.lastArgs = {};
    this.unsupported.clear();
    this.error = undefined;

    const entry = this.procs.get(this.entryVA);
    if (!entry) {
      this.frames = [];
      this.status = 'ERROR';
      this.error = `No P-Code procedure at 0x${hex(this.entryVA, 8)}`;
      return this.getState();
    }
    const args = new Map<string, SimValue>();
    for (const [k, v] of Object.entries(initialArgs ?? {})) args.set(k, v);
    this.frames = [{ proc: entry, insnIndex: 0, locals: new Map(), args, gosubStack: [] }];
    this.status = entry.insns.length ? 'READY' : 'FINISHED';
    return this.getState();
  }

  toggleBreakpoint(va: number): ExecutionState {
    const u = va >>> 0;
    if (this.breakpoints.has(u)) this.breakpoints.delete(u);
    else this.breakpoints.add(u);
    return this.getState();
  }

  setBreakpoints(vas: number[]): ExecutionState {
    this.breakpoints = new Set(vas.map(v => v >>> 0));
    return this.getState();
  }

  stepInto(): ExecutionState {
    if (this.status === 'FINISHED' || this.status === 'ERROR' || this.status === 'STEP_LIMIT') {
      return this.getState();
    }
    if (this.stepCount >= this.maxSteps) {
      this.status = 'STEP_LIMIT';
      return this.getState();
    }
    this.executeOne();
    return this.getState();
  }

  stepOver(): ExecutionState {
    if (this.status === 'FINISHED' || this.status === 'ERROR' || this.status === 'STEP_LIMIT') {
      return this.getState();
    }
    const startDepth = this.frames.length;
    this.executeOne();
    while (
      this.frames.length > startDepth &&
      (this.status === 'PAUSED' || this.status === 'READY') &&
      this.stepCount < this.maxSteps
    ) {
      const cur = this.currentInsn();
      if (cur && this.breakpoints.has(cur.va >>> 0)) {
        this.status = 'BREAKPOINT';
        break;
      }
      this.executeOne();
    }
    if (this.stepCount >= this.maxSteps && this.status === 'PAUSED') {
      this.status = 'STEP_LIMIT';
    }
    return this.getState();
  }

  continueRun(): ExecutionState {
    if (this.status === 'FINISHED' || this.status === 'ERROR' || this.status === 'STEP_LIMIT') {
      return this.getState();
    }
    let first = true;
    while (this.stepCount < this.maxSteps) {
      const cur = this.currentInsn();
      if (!cur) { this.status = 'FINISHED'; break; }
      if (!first && this.breakpoints.has(cur.va >>> 0)) {
        this.status = 'BREAKPOINT';
        break;
      }
      first = false;
      const s = this.executeOne();
      if (s === 'FINISHED' || s === 'ERROR' || s === 'UNSUPPORTED') break;
    }
    const endStatus = this.status as SimStatus;
    if (this.stepCount >= this.maxSteps && (endStatus === 'PAUSED' || endStatus === 'READY')) {
      this.status = 'STEP_LIMIT';
    }
    return this.getState();
  }

  getState(): ExecutionState {
    const top = this.frames[this.frames.length - 1];
    const cur = this.currentInsn();
    const locals: Record<string, SimValue> = {};
    const args: Record<string, SimValue> = {};
    if (top) {
      for (const [k, v] of top.locals) locals[k] = v;
      for (const [k, v] of top.args) args[k] = v;
    } else {
      Object.assign(locals, this.lastLocals);
      Object.assign(args, this.lastArgs);
    }
    return {
      status: this.status,
      procVA: top?.proc.va ?? this.entryVA,
      procName: top?.proc.fullName ?? '',
      insnIndex: top?.insnIndex ?? 0,
      currentVA: cur?.va ?? (top ? top.proc.va + top.proc.size : this.entryVA),
      stepCount: this.stepCount,
      maxSteps: this.maxSteps,
      stack: [...this.stack],
      fpuStack: [...this.fpuStack],
      locals,
      args,
      callStack: this.frames.map(f => ({
        procVA: f.proc.va,
        procName: f.proc.fullName,
        insnIndex: f.insnIndex,
        va: f.proc.insns[f.insnIndex]?.va ?? f.proc.va,
      })),
      breakpoints: [...this.breakpoints].sort((a, b) => a - b),
      history: [...this.history],
      unsupportedOpcodes: [...this.unsupported].sort(),
      error: this.error,
    };
  }

  exportTraceJson(): string {
    return JSON.stringify(
      {
        schemaVersion: 1,
        exportedAt: new Date().toISOString(),
        state: this.getState(),
      },
      null,
      2,
    );
  }

  private currentInsn(): PInsn | undefined {
    const top = this.frames[this.frames.length - 1];
    if (!top) return undefined;
    return top.proc.insns[top.insnIndex];
  }

  private pushHist(e: TraceEntry) {
    this.history.push(e);
    if (this.history.length > this.maxHistory) {
      this.history.splice(0, this.history.length - this.maxHistory);
    }
  }

  private readFrame(frame: InternalFrame, op?: POperand): SimValue {
    if (!op) return { kind: 'empty' };
    if (op.v >= 0) return frame.args.get(op.text) ?? simSym(op.text);
    return frame.locals.get(op.text) ?? { kind: 'empty' };
  }

  private writeFrame(frame: InternalFrame, op: POperand | undefined, val: SimValue) {
    if (!op) return;
    if (op.v >= 0) frame.args.set(op.text, val);
    else frame.locals.set(op.text, val);
  }

  private deref(frame: InternalFrame, v: SimValue | undefined): SimValue {
    if (!v) return { kind: 'empty' };
    if (v.kind === 'ref' && v.label) {
      if ((v.refOff ?? -1) >= 0) return frame.args.get(v.label) ?? simSym(v.label);
      return frame.locals.get(v.label) ?? { kind: 'empty' };
    }
    return v;
  }

  private jumpToOffset(frame: InternalFrame, targetOff: number): boolean {
    const idx = frame.proc.insns.findIndex(ins => ins.off === targetOff);
    if (idx < 0) return false;
    frame.insnIndex = idx;
    return true;
  }

  private executeOne(): SimStatus {
    const frame = this.frames[this.frames.length - 1];
    if (!frame) { this.status = 'FINISHED'; return this.status; }
    const insn = frame.proc.insns[frame.insnIndex];
    if (!insn) {
      this.frames.pop();
      this.status = this.frames.length ? 'PAUSED' : 'FINISHED';
      return this.status;
    }

    this.stepCount++;
    const mn = insn.mn;
    const o0 = insn.ops[0];
    const o1 = insn.ops[1];
    const opsStr = insn.ops.map(o => o.text).join(', ');
    let nextIdx: number | null = frame.insnIndex + 1;
    let tStatus: TraceEntry['status'] = 'OK';
    let note: string | undefined;

    const pop = (): SimValue => this.stack.pop() ?? { kind: 'empty' };
    const push = (v: SimValue) => this.stack.push(v);

    try {
      // ---- No-ops / statement boundaries / cleanup
      if (/^LargeBos|^Bos|^FFree|^ZeroRetVal|^GetLastError|^HardType|^CStr2(Ansi|Uni)|^CStrAry/.test(mn)) {
        // intentional no-op in symbolic VM
      }
      // ---- Literals
      else if (/^Lit(I2|I4|UI1|I1|Bool)\b|^LitI2_Byte|^LitI2$|^LitI4$/.test(mn)) {
        const v = o0 ? (o0.k === '1' && mn === 'LitI2_Byte' ? (o0.v << 24) >> 24 : o0.v) : 0;
        push(simInt(v));
      } else if (/^LitI2FP/.test(mn)) {
        this.fpuStack.push(o0?.v ?? 0);
      } else if (/^LitVar(I2|I4|UI1)/.test(mn)) {
        const v = simInt(o1?.v ?? o0?.v ?? 0);
        if (o0?.k === 'a') this.writeFrame(frame, o0, v);
        push(v);
      } else if (/^Lit(Var)?Str/.test(mn)) {
        const so = insn.ops.find(o => o.k === 's');
        const text = so && so.text.startsWith('"') ? JSON.parse(so.text) : (so?.text ?? '');
        const v = simStr(text);
        if (mn.startsWith('LitVar') && o0?.k === 'a') this.writeFrame(frame, o0, v);
        push(v);
      } else if (mn === 'LitNothing') {
        push({ kind: 'nothing' });
      } else if (/^LitVar_?(Null|Empty|Missing|TRUE|FALSE)/i.test(mn)) {
        const w = mn.replace(/^LitVar_?/, '').toLowerCase();
        const v: SimValue =
          w === 'true' ? simBool(true) :
          w === 'false' ? simBool(false) :
          w === 'null' ? { kind: 'null' } :
          w === 'missing' ? simSym('Missing') : { kind: 'empty' };
        if (o0?.k === 'a') this.writeFrame(frame, o0, v);
        push(v);
      } else if (/^LitR4|^LitR8/.test(mn) && insn.ops.length && insn.ops.every(o => o.k === '4')) {
        const dv = new DataView(new ArrayBuffer(8));
        let val = 0;
        if (insn.ops.length >= 2) { dv.setUint32(0, insn.ops[0].v >>> 0, true); dv.setUint32(4, insn.ops[1].v >>> 0, true); val = dv.getFloat64(0, true); }
        else { dv.setUint32(0, insn.ops[0].v >>> 0, true); val = dv.getFloat32(0, true); }
        if (/FP/.test(mn)) this.fpuStack.push(val);
        else push(simFloat(val));
      }
      // ---- Frame loads & stores
      else if (mn === 'FLdPrThis') {
        push({ kind: 'obj', label: 'Me' });
      } else if (/^FLdRfVar|^FLdZeroAd/.test(mn)) {
        push({ kind: 'ref', refOff: o0?.v ?? 0, label: o0?.text ?? 'var' });
      } else if (/^FLd(FPR4|FPR8)|^ILd(FPR4|FPR8)/.test(mn)) {
        this.fpuStack.push(toNumber(this.readFrame(frame, o0)));
      } else if (/^FLd|^ILd|^FDup/.test(mn)) {
        push(this.readFrame(frame, o0));
      } else if (/^(FSt|ISt)(FPR4|FPR8)/.test(mn)) {
        const v = this.fpuStack.pop() ?? 0;
        this.writeFrame(frame, o0, simFloat(v));
      } else if (/^FSt|^ISt/.test(mn)) {
        const noPop = /NoPop/.test(mn);
        const v = this.deref(frame, noPop ? this.stack[this.stack.length - 1] : pop());
        this.writeFrame(frame, o0, v);
      }
      // ---- Stack helpers
      else if (/^PopFPR/.test(mn)) {
        push(simFloat(this.fpuStack.pop() ?? 0));
      } else if (/^PopAd$|^PopTmp$/.test(mn)) {
        pop();
      } else if (/^PopTmpLdAd|^PopAdLd|^NewIfNull|^CastAd|^CVarRef|^CDargRef/.test(mn)) {
        if (!this.stack.length && o0?.k === 'a') push(this.readFrame(frame, o0));
      }
      // ---- Arithmetic, Concat, Bitwise, Compare
      else if (/^Concat/.test(mn)) {
        const b = toStringVal(this.deref(frame, pop()));
        const a = toStringVal(this.deref(frame, pop()));
        push(simStr(a + b));
      } else if (/^(Add|Sub|Mul|Div|IDv|Mod|Pwr|And|Or|Xor|Eqv|Imp(?!Ad))/.test(mn)) {
        const op = mn.match(/^(Add|Sub|Mul|Div|IDv|Mod|Pwr|And|Or|Xor|Eqv|Imp)/)![1];
        const isFpu = /R4|R8/.test(mn) && insn.pops === 0;
        const b = isFpu ? (this.fpuStack.pop() ?? 0) : toNumber(this.deref(frame, pop()));
        const a = isFpu ? (this.fpuStack.pop() ?? 0) : toNumber(this.deref(frame, pop()));
        let r = 0;
        if (op === 'Add') r = a + b;
        else if (op === 'Sub') r = a - b;
        else if (op === 'Mul') r = a * b;
        else if (op === 'Div') r = b === 0 ? 0 : a / b;
        else if (op === 'IDv') r = b === 0 ? 0 : Math.trunc(a / b);
        else if (op === 'Mod') r = b === 0 ? 0 : (a | 0) % (b | 0);
        else if (op === 'Pwr') r = Math.pow(a, b);
        else if (op === 'And') r = (a | 0) & (b | 0);
        else if (op === 'Or') r = (a | 0) | (b | 0);
        else if (op === 'Xor') r = (a | 0) ^ (b | 0);
        else if (op === 'Eqv') r = ~((a | 0) ^ (b | 0));
        else if (op === 'Imp') r = (~(a | 0)) | (b | 0);
        if (isFpu) this.fpuStack.push(r);
        else push(op === 'Div' || op === 'Pwr' ? simFloat(r) : simInt(r));
      } else if (/^(Eq|Ne|Lt|Le|Gt|Ge)(?!xt)/.test(mn)) {
        const op = mn.match(/^(Eq|Ne|Lt|Le|Gt|Ge)/)![1];
        const isStr = /Str/.test(mn);
        const isFpu = /R4|R8/.test(mn) && insn.pops === 0;
        let res = false;
        if (isStr) {
          const b = toStringVal(this.deref(frame, pop()));
          const a = toStringVal(this.deref(frame, pop()));
          res = op === 'Eq' ? a === b : op === 'Ne' ? a !== b : op === 'Lt' ? a < b : op === 'Le' ? a <= b : op === 'Gt' ? a > b : a >= b;
        } else {
          const b = isFpu ? (this.fpuStack.pop() ?? 0) : toNumber(this.deref(frame, pop()));
          const a = isFpu ? (this.fpuStack.pop() ?? 0) : toNumber(this.deref(frame, pop()));
          res = op === 'Eq' ? a === b : op === 'Ne' ? a !== b : op === 'Lt' ? a < b : op === 'Le' ? a <= b : op === 'Gt' ? a > b : a >= b;
        }
        push(simBool(res));
      } else if (/^Not/.test(mn)) {
        const v = this.deref(frame, pop());
        push(v.kind === 'bool' ? simBool(!v.value) : simInt(~(toNumber(v) | 0)));
      } else if (/^UMi/.test(mn)) {
        if (/R4|R8/.test(mn) && insn.pops === 0) this.fpuStack.push(-(this.fpuStack.pop() ?? 0));
        else push(simInt(-toNumber(this.deref(frame, pop()))));
      }
      // ---- Conversions & Intrinsics
      else if (/^FnLen/.test(mn)) {
        const v = o0?.k === 'a' ? this.readFrame(frame, o0) : this.deref(frame, pop());
        push(simInt(toStringVal(v).length * (/LenB/.test(mn) ? 2 : 1)));
      } else if (/^C(Str|I2|I4|UI1|Bool|R4|R8|Var)/.test(mn)) {
        const to = mn.match(/^C(Str|I2|I4|UI1|Bool|R4|R8|Var)/)![1];
        const v = this.deref(frame, pop());
        if (to === 'Str') push(simStr(toStringVal(v)));
        else if (to === 'Bool') push(simBool(toBoolVal(v)));
        else if (to === 'R4' || to === 'R8') this.fpuStack.push(toNumber(v));
        else if (to === 'Var') push(v);
        else push(simInt(toNumber(v)));
      }
      // ---- Control flow
      else if (mn === 'Branch') {
        const t = insn.ops.find(o => o.k === 'l');
        if (t && this.jumpToOffset(frame, t.v)) { nextIdx = null; tStatus = 'BRANCH'; note = `jump -> ${t.text}`; }
      } else if (mn === 'BranchF' || mn === 'BranchT' || mn === 'BranchFVar' || mn === 'BranchTVar') {
        const cond = toBoolVal(this.deref(frame, pop()));
        const take = mn.startsWith('BranchF') ? !cond : cond;
        const t = insn.ops.find(o => o.k === 'l');
        tStatus = 'BRANCH';
        if (take && t && this.jumpToOffset(frame, t.v)) { nextIdx = null; note = `taken -> ${t.text}`; }
        else note = 'not taken';
      } else if (mn === 'OnGoto' || mn === 'OnGosub') {
        const idx = toNumber(this.deref(frame, pop())) | 0;
        const targetOp = idx >= 1 && idx <= insn.ops.length ? insn.ops[idx - 1] : undefined;
        tStatus = 'BRANCH';
        if (targetOp && targetOp.k === 'l') {
          if (mn === 'OnGosub') frame.gosubStack.push(frame.insnIndex + 1);
          if (this.jumpToOffset(frame, targetOp.v)) { nextIdx = null; note = `${mn}[${idx}] -> ${targetOp.text}`; }
        } else note = `${mn}[${idx}] out of range (fallthrough)`;
      } else if (mn === 'Gosub') {
        const t = insn.ops.find(o => o.k === 'l');
        if (t) { frame.gosubStack.push(frame.insnIndex + 1); if (this.jumpToOffset(frame, t.v)) { nextIdx = null; tStatus = 'CALL'; note = `gosub -> ${t.text}`; } }
      } else if (mn === 'Return') {
        const retIdx = frame.gosubStack.pop();
        if (retIdx !== undefined) { frame.insnIndex = retIdx; nextIdx = null; tStatus = 'RETURN'; }
      } else if (mn === 'OnErrorGoto') {
        note = `error handler registered: ${o0?.text ?? '0'}`;
      } else if (/^ExitProc/.test(mn) || mn === 'End' || mn === 'Stop') {
        tStatus = 'RETURN';
        note = mn;
        if (this.frames.length === 1 || mn === 'End' || mn === 'Stop') {
          this.lastLocals = Object.fromEntries(frame.locals.entries());
          this.lastArgs = Object.fromEntries(frame.args.entries());
        }
        this.frames.pop();
        nextIdx = null;
        if (mn === 'End' || mn === 'Stop' || this.frames.length === 0) {
          this.frames = [];
          this.status = 'FINISHED';
        } else {
          this.status = 'PAUSED';
        }
      }
      // ---- Calls (internal P-Code or explicit runtime stubs)
      else if (/^ImpAdCall|^VCall|^ThisVCall|^Late/.test(mn)) {
        const x = insn.ops.find(o => o.k === 'x' || o.k === 'c');
        const argBytes = x?.v2 ?? insn.ops.find(o => o.k === '2')?.v ?? 0;
        const nArgs = Math.min(16, Math.max(0, Math.floor(argBytes / 4)));
        const args: SimValue[] = [];
        for (let k = 0; k < nArgs && this.stack.length; k++) args.push(this.deref(frame, pop()));
        args.reverse();
        const rawTarget = (x?.text ?? opsStr).split(',')[0].trim();
        const cleanName = vbRuntimeName(rawTarget);
        const stub = invokeRuntimeStub(cleanName, args);
        tStatus = 'STUB';
        note = stub.note;
        if (!/Hresult/.test(mn) && stub.returnValue) {
          if (/FPR/.test(mn)) this.fpuStack.push(toNumber(stub.returnValue));
          else push(stub.returnValue);
        }
      }
      // ---- Unsupported opcode (never fabricate silently!)
      else {
        tStatus = 'UNSUPPORTED';
        this.unsupported.add(mn);
        note = `Unsupported P-Code opcode "${mn}" — state preserved without fabrication.`;
        this.status = 'UNSUPPORTED';
      }

      if (nextIdx !== null && this.frames[this.frames.length - 1] === frame) {
        frame.insnIndex = nextIdx;
        if (frame.insnIndex >= frame.proc.insns.length) {
          this.frames.pop();
          if (this.frames.length === 0 && this.status !== 'UNSUPPORTED') this.status = 'FINISHED';
        }
      }
      if (this.status === 'READY') this.status = 'PAUSED';
    } catch (e) {
      tStatus = 'ERROR';
      this.status = 'ERROR';
      this.error = (e as Error).message;
      note = this.error;
    }

    this.pushHist({
      step: this.stepCount,
      procVA: frame.proc.va,
      procName: frame.proc.fullName,
      va: insn.va,
      off: insn.off,
      mn,
      ops: opsStr,
      stackDepth: this.stack.length,
      status: tStatus,
      note,
    });
    return this.status;
  }
}

export { formatSimValue };
