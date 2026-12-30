// Safe static IA-32 (Native x86) Symbolic Execution Tracer for VB5/VB6 procedures.
// Tracks concrete & symbolic registers (EAX..EDI), stack/frame slots, CPU flags,
// branch conditions, and API/runtime call stubs without ever executing target binaries.

import { hex, type Image } from '../pe/pe';
import { symbolName, type Analysis } from '../analysis/analysis';
import { branchTarget, decode, isCall, isCondJmp, isRet, isUncondJmp, type Insn, type Operand } from '../x86/decoder';
import { formatInsn } from '../x86/format';
import { lookupRuntimeFunction } from '../runtime/intelligence';

export type Reg32 = 'eax' | 'ecx' | 'edx' | 'ebx' | 'esp' | 'ebp' | 'esi' | 'edi';

export interface SymVal {
  kind: 'const' | 'sym' | 'str';
  value?: number;
  expr?: string;
  text?: string;
  va?: number;
}

export interface SymFlags {
  zf?: boolean | string;
  sf?: boolean | string;
  cf?: boolean | string;
  lastCmp?: string;
}

export interface NativeInsnRow {
  va: number;
  bytes: string;
  text: string;
  mn: string;
}

export interface NativeTraceEntry {
  step: number;
  va: number;
  text: string;
  status: 'OK' | 'BRANCH_TAKEN' | 'BRANCH_NOT_TAKEN' | 'BRANCH_SYMBOLIC' | 'CALL_STUB' | 'RET' | 'UNSUPPORTED';
  note?: string;
}

export interface NativeBranchRecord {
  va: number;
  mn: string;
  cond: string;
  decision: 'TAKEN' | 'NOT_TAKEN' | 'SYMBOLIC_FALLTHROUGH';
}

export interface NativeSymState {
  status: 'READY' | 'PAUSED' | 'BREAKPOINT' | 'FINISHED' | 'STEP_LIMIT' | 'ERROR';
  procVA: number;
  procName: string;
  insnIndex: number;
  currentVA: number;
  stepCount: number;
  maxSteps: number;
  regs: Record<Reg32, SymVal>;
  flags: SymFlags;
  stackSlots: { slot: string; val: SymVal }[];
  branchConditions: NativeBranchRecord[];
  breakpoints: number[];
  history: NativeTraceEntry[];
  unsupportedMnemonics: string[];
  error?: string;
}

export function symConst(v: number): SymVal { return { kind: 'const', value: v | 0 }; }
export function symExpr(expr: string): SymVal { return { kind: 'sym', expr }; }
export function symStr(text: string, va: number): SymVal { return { kind: 'str', text, va }; }

export function formatSymVal(v: SymVal | undefined): string {
  if (!v) return '?';
  if (v.kind === 'const') return `${v.value} (0x${((v.value ?? 0) >>> 0).toString(16).toUpperCase()})`;
  if (v.kind === 'str') return `${JSON.stringify(v.text ?? '')} @ 0x${hex(v.va ?? 0, 8)}`;
  return v.expr ?? '?';
}

function reg32Of(r?: string): Reg32 | undefined {
  if (!r) return undefined;
  const k = r.toLowerCase();
  if (k === 'eax' || k === 'ax' || k === 'al' || k === 'ah') return 'eax';
  if (k === 'ecx' || k === 'cx' || k === 'cl' || k === 'ch') return 'ecx';
  if (k === 'edx' || k === 'dx' || k === 'dl' || k === 'dh') return 'edx';
  if (k === 'ebx' || k === 'bx' || k === 'bl' || k === 'bh') return 'ebx';
  if (k === 'esp' || k === 'sp') return 'esp';
  if (k === 'ebp' || k === 'bp') return 'ebp';
  if (k === 'esi' || k === 'si') return 'esi';
  if (k === 'edi' || k === 'di') return 'edi';
  return undefined;
}

const DEFAULT_ESP = 0x0019ff00;
const DEFAULT_EBP = 0x0019ff20;

export interface NativeTracerOptions {
  maxSteps?: number;
  breakpoints?: number[];
}

export class NativeSymbolicTracer {
  readonly procVA: number;
  readonly procName: string;
  readonly insns: Insn[] = [];
  readonly rows: NativeInsnRow[] = [];
  private readonly vaToIdx = new Map<number, number>();
  private readonly an?: Analysis;
  private readonly maxSteps: number;

  private status: NativeSymState['status'] = 'READY';
  private insnIndex = 0;
  private stepCount = 0;
  private regs!: Record<Reg32, SymVal>;
  private flags: SymFlags = {};
  private mem = new Map<string, SymVal>();
  private branchConditions: NativeBranchRecord[] = [];
  private branchOverrides = new Map<number, boolean>();
  private breakpoints = new Set<number>();
  private history: NativeTraceEntry[] = [];
  private unsupported = new Set<string>();
  private error?: string;

  constructor(
    bytes: Uint8Array,
    procVA: number,
    procEnd: number,
    procName: string,
    offsetOf: (va: number) => number,
    an?: Analysis,
    opts?: NativeTracerOptions,
  ) {
    this.procVA = procVA;
    this.procName = procName;
    this.an = an;
    this.maxSteps = Math.max(1, Math.min(opts?.maxSteps ?? 2000, 20000));
    for (const bp of opts?.breakpoints ?? []) this.breakpoints.add(bp >>> 0);

    let cur = procVA;
    const limit = Math.min(procEnd, procVA + 0x10000);
    while (cur < limit && this.insns.length < 4096) {
      const off = offsetOf(cur);
      if (off < 0 || off >= bytes.length) break;
      const ins = decode(bytes, off, cur);
      if (!ins || ins.len <= 0) break;
      this.vaToIdx.set(ins.va >>> 0, this.insns.length);
      this.insns.push(ins);
      const raw = bytes.subarray(off, Math.min(bytes.length, off + ins.len));
      const text = formatInsn(ins, an ? { name: va => symbolName(an, va) } : undefined);
      this.rows.push({
        va: ins.va,
        bytes: [...raw].map(b => b.toString(16).padStart(2, '0')).join(' '),
        text,
        mn: ins.mn,
      });
      cur += ins.len;
    }
    this.reset();
  }

  static fromBytes(bytes: Uint8Array, procVA: number, procName: string, opts?: NativeTracerOptions): NativeSymbolicTracer {
    return new NativeSymbolicTracer(bytes, procVA, procVA + bytes.length, procName, va => va - procVA, undefined, opts);
  }

  static fromSession(img: Image, an: Analysis, procVA: number, opts?: NativeTracerOptions): NativeSymbolicTracer {
    const f = an.funcByVA.get(procVA);
    if (!f) throw new Error(`No native procedure at 0x${hex(procVA, 8)}`);
    return new NativeSymbolicTracer(img.bytes, f.va, f.end, f.fullName, va => img.offsetOf(va), an, opts);
  }

  reset(): NativeSymState {
    this.insnIndex = 0;
    this.stepCount = 0;
    this.flags = {};
    this.mem.clear();
    this.branchConditions = [];
    this.history = [];
    this.unsupported.clear();
    this.error = undefined;
    this.regs = {
      eax: symExpr('eax_0'),
      ecx: symExpr('ecx_0'),
      edx: symExpr('edx_0'),
      ebx: symExpr('ebx_0'),
      esp: symConst(DEFAULT_ESP),
      ebp: symConst(DEFAULT_EBP),
      esi: symExpr('esi_0'),
      edi: symExpr('edi_0'),
    };
    this.status = this.insns.length ? 'READY' : 'FINISHED';
    return this.getState();
  }

  toggleBreakpoint(va: number): NativeSymState {
    const u = va >>> 0;
    if (this.breakpoints.has(u)) this.breakpoints.delete(u);
    else this.breakpoints.add(u);
    return this.getState();
  }

  setBranchOverride(va: number, take: boolean | null): NativeSymState {
    const u = va >>> 0;
    if (take === null) this.branchOverrides.delete(u);
    else this.branchOverrides.set(u, take);
    return this.getState();
  }

  stepInto(): NativeSymState {
    if (this.status === 'FINISHED' || this.status === 'ERROR' || this.status === 'STEP_LIMIT') return this.getState();
    if (this.stepCount >= this.maxSteps) { this.status = 'STEP_LIMIT'; return this.getState(); }
    this.executeOne();
    return this.getState();
  }

  continueRun(): NativeSymState {
    if (this.status === 'FINISHED' || this.status === 'ERROR' || this.status === 'STEP_LIMIT') return this.getState();
    let first = true;
    while (this.stepCount < this.maxSteps) {
      const ins = this.insns[this.insnIndex];
      if (!ins) { this.status = 'FINISHED'; break; }
      if (!first && this.breakpoints.has(ins.va >>> 0)) { this.status = 'BREAKPOINT'; break; }
      first = false;
      const st = this.executeOne();
      if (st === 'FINISHED' || st === 'ERROR') break;
    }
    const endSt = this.status as NativeSymState['status'];
    if (this.stepCount >= this.maxSteps && (endSt === 'PAUSED' || endSt === 'READY')) this.status = 'STEP_LIMIT';
    return this.getState();
  }

  getState(): NativeSymState {
    const ins = this.insns[this.insnIndex];
    const stackSlots = [...this.mem.entries()].slice(-40).map(([slot, val]) => ({ slot, val }));
    return {
      status: this.status,
      procVA: this.procVA,
      procName: this.procName,
      insnIndex: this.insnIndex,
      currentVA: ins?.va ?? this.procVA,
      stepCount: this.stepCount,
      maxSteps: this.maxSteps,
      regs: { ...this.regs },
      flags: { ...this.flags },
      stackSlots,
      branchConditions: [...this.branchConditions],
      breakpoints: [...this.breakpoints].sort((a, b) => a - b),
      history: [...this.history],
      unsupportedMnemonics: [...this.unsupported].sort(),
      error: this.error,
    };
  }

  exportTraceJson(): string {
    return JSON.stringify({ schemaVersion: 1, exportedAt: new Date().toISOString(), state: this.getState() }, null, 2);
  }

  private memKey(op: Operand): string {
    const base = op.base ? op.base.toLowerCase() : '';
    const disp = op.disp ?? 0;
    if (base === 'ebp') {
      if (disp < 0) return `var_${(-disp).toString(16).toUpperCase()}`;
      if (disp >= 8) return `arg_${disp.toString(16).toUpperCase()}`;
      return `ebp+${disp}`;
    }
    if (base === 'esp' && this.regs.esp.kind === 'const') {
      const addr = ((this.regs.esp.value ?? DEFAULT_ESP) + disp) >>> 0;
      return `stk_0x${addr.toString(16)}`;
    }
    if (!base && !op.idx && disp) {
      const sym = this.an ? symbolName(this.an, disp >>> 0) : undefined;
      return sym ?? `[0x${hex(disp >>> 0, 8)}]`;
    }
    return `[${base}${op.idx ? '+' + op.idx : ''}${disp ? (disp > 0 ? '+0x' + disp.toString(16) : '-0x' + (-disp).toString(16)) : ''}]`;
  }

  private readOp(op: Operand | undefined): SymVal {
    if (!op) return symExpr('?');
    if (op.t === 'r') {
      const r = reg32Of(op.r);
      return r ? this.regs[r] : symExpr(op.r ?? '?');
    }
    if (op.t === 'i') {
      const v = op.v ?? 0;
      const sl = this.an?.strings.get(v >>> 0);
      if (sl) return symStr(sl.text, v >>> 0);
      return symConst(v);
    }
    if (op.t === 'm') {
      const k = this.memKey(op);
      return this.mem.get(k) ?? symExpr(k);
    }
    return symExpr(op.v !== undefined ? `0x${hex(op.v >>> 0)}` : '?');
  }

  private writeOp(op: Operand | undefined, val: SymVal) {
    if (!op) return;
    if (op.t === 'r') {
      const r = reg32Of(op.r);
      if (r) this.regs[r] = val;
    } else if (op.t === 'm') {
      this.mem.set(this.memKey(op), val);
    }
  }

  private pushStack(val: SymVal) {
    if (this.regs.esp.kind === 'const') {
      const next = ((this.regs.esp.value ?? DEFAULT_ESP) - 4) >>> 0;
      this.regs.esp = symConst(next);
      this.mem.set(`stk_0x${next.toString(16)}`, val);
    }
  }

  private popStack(): SymVal {
    if (this.regs.esp.kind === 'const') {
      const cur = (this.regs.esp.value ?? DEFAULT_ESP) >>> 0;
      const v = this.mem.get(`stk_0x${cur.toString(16)}`) ?? symExpr(`stk_0x${cur.toString(16)}`);
      this.regs.esp = symConst((cur + 4) >>> 0);
      return v;
    }
    return symExpr('popped');
  }

  private updateFlagsFromCmp(a: SymVal, b: SymVal, opLabel: string) {
    if (a.kind === 'const' && b.kind === 'const') {
      const av = a.value ?? 0, bv = b.value ?? 0;
      const res = (av - bv) | 0;
      this.flags = { zf: res === 0, sf: res < 0, cf: (av >>> 0) < (bv >>> 0), lastCmp: `${av} ${opLabel} ${bv}` };
    } else {
      const expr = `${formatSymVal(a)} ${opLabel} ${formatSymVal(b)}`;
      this.flags = { zf: `(${expr}) == 0`, sf: `(${expr}) < 0`, cf: `unsigned(${expr}) < 0`, lastCmp: expr };
    }
  }

  private evalCond(mn: string): boolean | null {
    const zf = typeof this.flags.zf === 'boolean' ? this.flags.zf : null;
    const sf = typeof this.flags.sf === 'boolean' ? this.flags.sf : null;
    const cf = typeof this.flags.cf === 'boolean' ? this.flags.cf : null;
    switch (mn) {
      case 'je': case 'jz': return zf;
      case 'jne': case 'jnz': return zf === null ? null : !zf;
      case 'jl': case 'jnge': return sf;
      case 'jge': case 'jnl': return sf === null ? null : !sf;
      case 'jle': case 'jng': return zf === null || sf === null ? null : (zf || sf);
      case 'jg': case 'jnle': return zf === null || sf === null ? null : (!zf && !sf);
      case 'jb': case 'jnae': case 'jc': return cf;
      case 'jae': case 'jnb': case 'jnc': return cf === null ? null : !cf;
      case 'jbe': case 'jna': return cf === null || zf === null ? null : (cf || zf);
      case 'ja': case 'jnbe': return cf === null || zf === null ? null : (!cf && !zf);
      case 'js': return sf;
      case 'jns': return sf === null ? null : !sf;
      default: return null;
    }
  }

  private executeOne(): NativeSymState['status'] {
    const ins = this.insns[this.insnIndex];
    if (!ins) { this.status = 'FINISHED'; return this.status; }
    const row = this.rows[this.insnIndex];
    this.stepCount++;

    const mn = ins.mn.toLowerCase();
    const o0 = ins.ops[0], o1 = ins.ops[1];
    let nextIdx: number | null = this.insnIndex + 1;
    let tStatus: NativeTraceEntry['status'] = 'OK';
    let note: string | undefined;

    try {
      if (mn === 'nop' || mn === 'cld' || mn === 'std') {
        // no-op
      } else if (mn === 'mov' || mn === 'movzx' || mn === 'movsx') {
        this.writeOp(o0, this.readOp(o1));
      } else if (mn === 'lea') {
        if (o1 && o1.t === 'm') {
          const baseReg = o1.base ? reg32Of(o1.base) : undefined;
          const bv = baseReg ? this.regs[baseReg] : undefined;
          if (bv?.kind === 'const' && !o1.idx) this.writeOp(o0, symConst((bv.value ?? 0) + (o1.disp ?? 0)));
          else this.writeOp(o0, symExpr(`&${this.memKey(o1)}`));
        }
      } else if (mn === 'push') {
        this.pushStack(this.readOp(o0));
      } else if (mn === 'pop') {
        this.writeOp(o0, this.popStack());
      } else if (mn === 'xor' && o0?.t === 'r' && o1?.t === 'r' && o0.r === o1.r) {
        this.writeOp(o0, symConst(0));
        this.flags = { zf: true, sf: false, cf: false, lastCmp: `${o0.r} = 0` };
      } else if (mn === 'add' || mn === 'sub' || mn === 'and' || mn === 'or' || mn === 'xor' || mn === 'shl' || mn === 'shr' || mn === 'sar' || mn === 'imul') {
        const a = this.readOp(o0), b = this.readOp(o1);
        if (a.kind === 'const' && b.kind === 'const') {
          const av = a.value ?? 0, bv = b.value ?? 0;
          const res =
            mn === 'add' ? (av + bv) | 0 :
            mn === 'sub' ? (av - bv) | 0 :
            mn === 'and' ? (av & bv) | 0 :
            mn === 'or' ? (av | bv) | 0 :
            mn === 'xor' ? (av ^ bv) | 0 :
            mn === 'shl' ? (av << (bv & 31)) | 0 :
            mn === 'shr' ? (av >>> (bv & 31)) | 0 :
            mn === 'sar' ? (av >> (bv & 31)) | 0 :
            Math.imul(av, bv);
          this.writeOp(o0, symConst(res));
          this.flags = { zf: res === 0, sf: res < 0, cf: false, lastCmp: `${mn} -> ${res}` };
        } else {
          const sym = symExpr(`(${formatSymVal(a)} ${mn} ${formatSymVal(b)})`);
          this.writeOp(o0, sym);
          this.flags = { zf: `${sym.expr} == 0`, sf: `${sym.expr} < 0`, lastCmp: sym.expr };
        }
      } else if (mn === 'inc' || mn === 'dec' || mn === 'neg' || mn === 'not') {
        const a = this.readOp(o0);
        if (a.kind === 'const') {
          const av = a.value ?? 0;
          const res = mn === 'inc' ? (av + 1) | 0 : mn === 'dec' ? (av - 1) | 0 : mn === 'neg' ? (-av) | 0 : (~av) | 0;
          this.writeOp(o0, symConst(res));
          this.flags = { zf: res === 0, sf: res < 0, cf: false };
        } else {
          this.writeOp(o0, symExpr(`${mn}(${formatSymVal(a)})`));
        }
      } else if (mn === 'cmp') {
        this.updateFlagsFromCmp(this.readOp(o0), this.readOp(o1), '-');
      } else if (mn === 'test') {
        const a = this.readOp(o0), b = this.readOp(o1);
        if (a.kind === 'const' && b.kind === 'const') {
          const res = ((a.value ?? 0) & (b.value ?? 0)) | 0;
          this.flags = { zf: res === 0, sf: res < 0, cf: false, lastCmp: `${a.value} & ${b.value}` };
        } else {
          const expr = `${formatSymVal(a)} & ${formatSymVal(b)}`;
          this.flags = { zf: `(${expr}) == 0`, sf: `(${expr}) < 0`, cf: false, lastCmp: expr };
        }
      } else if (mn === 'cdq') {
        this.regs.edx = this.regs.eax.kind === 'const' ? symConst((this.regs.eax.value ?? 0) < 0 ? -1 : 0) : symExpr('sign(eax)');
      } else if (isUncondJmp(ins)) {
        const tgt = branchTarget(ins);
        const idx = tgt !== undefined ? this.vaToIdx.get(tgt >>> 0) : undefined;
        if (idx !== undefined) { nextIdx = idx; tStatus = 'BRANCH_TAKEN'; note = `jmp -> 0x${hex(tgt!, 8)}`; }
        else { tStatus = 'RET'; this.status = 'FINISHED'; nextIdx = null; note = `tail jump -> 0x${hex(tgt ?? 0, 8)}`; }
      } else if (isCondJmp(ins)) {
        const tgt = branchTarget(ins);
        const condStr = this.flags.lastCmp ? `${mn} (${this.flags.lastCmp})` : mn;
        const ov = this.branchOverrides.get(ins.va >>> 0);
        const evalRes = ov !== undefined ? ov : this.evalCond(mn);
        const idx = tgt !== undefined ? this.vaToIdx.get(tgt >>> 0) : undefined;
        if (evalRes === true && idx !== undefined) {
          nextIdx = idx;
          tStatus = 'BRANCH_TAKEN';
          note = `taken -> 0x${hex(tgt!, 8)}`;
          this.branchConditions.push({ va: ins.va, mn, cond: condStr, decision: 'TAKEN' });
        } else if (evalRes === false) {
          tStatus = 'BRANCH_NOT_TAKEN';
          note = 'not taken';
          this.branchConditions.push({ va: ins.va, mn, cond: condStr, decision: 'NOT_TAKEN' });
        } else {
          tStatus = 'BRANCH_SYMBOLIC';
          note = `symbolic branch (${condStr}) — fallthrough (use Force Take/Skip to explore)`;
          this.branchConditions.push({ va: ins.va, mn, cond: condStr, decision: 'SYMBOLIC_FALLTHROUGH' });
        }
      } else if (isCall(ins)) {
        const tgt = branchTarget(ins);
        const sym = tgt !== undefined && this.an ? (symbolName(this.an, tgt) ?? `sub_${hex(tgt, 8)}`) : row.text.replace(/^call\s+/i, '');
        const rtInfo = lookupRuntimeFunction(sym);
        this.regs.eax = symExpr(rtInfo ? `ret_${rtInfo.returnType.split(' ')[0]}(${sym})` : `ret(${sym})`);
        this.regs.ecx = symExpr(`clobber_ecx(${sym})`);
        this.regs.edx = symExpr(`clobber_edx(${sym})`);
        tStatus = 'CALL_STUB';
        note = rtInfo
          ? `MSVBVM stub: ${sym} -> ${rtInfo.vbEquivalent} [${rtInfo.category}${rtInfo.riskTag !== 'BENIGN' ? ', ' + rtInfo.riskTag : ''}]`
          : `symbolic stub: ${sym} (never executed)`;
      } else if (isRet(ins)) {
        tStatus = 'RET';
        note = `return EAX=${formatSymVal(this.regs.eax)}`;
        this.status = 'FINISHED';
        nextIdx = null;
      } else {
        tStatus = 'UNSUPPORTED';
        this.unsupported.add(mn);
        note = `unsupported x86 opcode "${mn}" — registers preserved`;
      }

      if (nextIdx !== null) {
        this.insnIndex = nextIdx;
        if (this.insnIndex >= this.insns.length) this.status = 'FINISHED';
        else if (this.status === 'READY') this.status = 'PAUSED';
      }
    } catch (e) {
      this.status = 'ERROR';
      this.error = (e as Error).message;
      note = this.error;
    }

    this.history.push({ step: this.stepCount, va: ins.va, text: row.text, status: tStatus, note });
    if (this.history.length > 2000) this.history.splice(0, this.history.length - 2000);
    return this.status;
  }
}
