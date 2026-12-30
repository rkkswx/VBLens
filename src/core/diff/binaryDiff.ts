// Deep Semantic, address-independent Binary & Procedure Diff for VB5/VB6 executables.
// Compares procedures using normalized instruction/operand shapes, CFG branch counts,
// called API/symbol sets, and referenced string literals—detecting behavioral changes
// even when addresses shift or byte sizes remain identical.

import type { Image } from '../pe/pe';
import type { VBProject } from '../vb/structures';
import { symbolName, type Analysis } from '../analysis/analysis';
import type { ParsedForm } from '../vb/forms';
import type { PCodeProc } from '../pcode/pcode';
import { branchTarget, decode, isCall, isCondJmp, isUncondJmp } from '../x86/decoder';
import { listUnifiedResources } from '../resources/explorer';

export interface ProcDescriptor {
  key: string; // semantic identity: fullName
  name: string;
  kind: string;
  va: number;
  size: number;
  argBytes: number;
  isPCode: boolean;
  insnCount: number;
  branchCount: number;
  callees: string[];
  strings: string[];
  fingerprint: string;
}

export interface ControlDescriptor {
  key: string; // Object.Control(Index)
  className: string;
  caption: string;
  propCount: number;
  picCount: number;
}

export interface ResourceDescriptor {
  key: string; // source:type:name
  size: number;
  mime: string;
}

export interface BinaryDiffSnapshot {
  fileName: string;
  sha256: string;
  projectName: string;
  compileMode: string;
  sections: { name: string; vsize: number; rawSize: number }[];
  procedures: ProcDescriptor[];
  controls: ControlDescriptor[];
  dependencies: string[];
  strings: string[];
  resources: ResourceDescriptor[];
}

export interface ProcModification {
  key: string;
  kind: string;
  baseVA: number;
  targetVA: number;
  sizeDelta: number;
  branchDelta: number;
  addedCallees: string[];
  removedCallees: string[];
  behavioralFlags: string[];
  reasons: string[];
}

export interface BinaryDiffReport {
  schemaVersion: 1;
  generatedAt: string;
  base: { fileName: string; sha256: string; projectName: string; compileMode: string };
  target: { fileName: string; sha256: string; projectName: string; compileMode: string };
  identicalBinary: boolean;
  sections: { added: string[]; removed: string[]; modified: { name: string; sizeDelta: number }[] };
  procedures: { added: ProcDescriptor[]; removed: ProcDescriptor[]; modified: ProcModification[]; unchangedCount: number };
  events: { added: string[]; removed: string[]; modified: string[] };
  controls: { added: string[]; removed: string[]; modified: { key: string; detail: string }[] };
  dependencies: { added: string[]; removed: string[] };
  resources: { added: string[]; removed: string[]; modified: { key: string; sizeDelta: number }[] };
  strings: { added: string[]; removed: string[]; addedCount: number; removedCount: number };
}

function fnv1a(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

function analyzeNativeProcSemantics(img: Image, an: Analysis, va: number, end: number) {
  const callees = new Set<string>();
  const strings = new Set<string>();
  const tokens: string[] = [];
  let insnCount = 0;
  let branchCount = 0;
  let cur = va;
  const maxEnd = Math.min(end, va + 0x10000);

  while (cur < maxEnd && insnCount < 4096) {
    const off = img.offsetOf(cur);
    if (off < 0) break;
    const ins = decode(img.bytes, off, cur);
    if (!ins || ins.len <= 0) break;
    insnCount++;

    const isBr = isCondJmp(ins) || isUncondJmp(ins);
    if (isBr) branchCount++;

    if (isCall(ins)) {
      const tgt = branchTarget(ins);
      const sym = tgt !== undefined ? symbolName(an, tgt) : undefined;
      if (sym) {
        callees.add(sym);
        tokens.push(`call:${sym}`);
      } else {
        tokens.push(`call:${ins.ops.map(o => o.t).join(',')}`);
      }
    } else if (isBr) {
      tokens.push(`${ins.mn}:br`);
    } else {
      // Normalize operands: keep register names & small constants, abstract shifted VAs
      const normOps = ins.ops.map(o => {
        if (o.t === 'r') return `r:${o.r ?? ''}`;
        if (o.t === 'i') {
          const iv = o.v ?? 0;
          const sl = an.strings.get(iv >>> 0);
          if (sl) { strings.add(sl.text); return `str:${fnv1a(sl.text)}`; }
          return Math.abs(iv) <= 0xffff ? `i:${iv}` : 'i:VA';
        }
        if (o.t === 'm') {
          if (!o.base && !o.idx && o.disp !== undefined) {
            const sym = symbolName(an, o.disp >>> 0);
            return sym ? `m:${sym}` : 'm:VA';
          }
          return `m:${o.base ?? ''}+${o.disp !== undefined && Math.abs(o.disp) <= 0x1000 ? o.disp : 'D'}`;
        }
        return o.t;
      });
      tokens.push(`${ins.mn}:${normOps.join(',')}`);
    }
    cur += ins.len;
  }

  const sortedCallees = [...callees].sort();
  const sortedStrings = [...strings].sort();
  const fingerprint = fnv1a(`${branchCount}|${tokens.join(';')}|${sortedCallees.join(',')}`);
  return { insnCount, branchCount, callees: sortedCallees, strings: sortedStrings, fingerprint };
}

function analyzePCodeProcSemantics(pc: PCodeProc) {
  const callees = new Set<string>();
  const strings = new Set<string>();
  const tokens: string[] = [];
  let branchCount = 0;

  for (const ins of pc.insns) {
    if (ins.cat === 'branch') branchCount++;
    const normOps = ins.ops.map(o => {
      if (o.k === 'l') return 'L'; // abstract shifted jump target offset
      if (o.k === 'a') return `a:${o.v}`; // frame offset
      if (o.k === 's') {
        if (o.text.startsWith('"')) strings.add(o.text);
        return `s:${o.text}`;
      }
      if (o.k === 'x' || o.k === 'c') {
        const target = o.text.split(',')[0].trim();
        if (target) callees.add(target);
        return `${o.k}:${target}`;
      }
      return `${o.k}:${o.v}`;
    });
    tokens.push(`${ins.mn}(${normOps.join(',')})`);
  }

  const sortedCallees = [...callees].sort();
  const sortedStrings = [...strings].sort();
  const fingerprint = fnv1a(`${branchCount}|${tokens.join(';')}`);
  return { insnCount: pc.insns.length, branchCount, callees: sortedCallees, strings: sortedStrings, fingerprint };
}

export function extractDiffSnapshot(
  fileName: string,
  sha256: string,
  img: Image,
  project: VBProject,
  an: Analysis,
  forms: Map<number, ParsedForm>,
  pcode: Map<number, PCodeProc>,
): BinaryDiffSnapshot {
  const procedures: ProcDescriptor[] = an.funcs.map(f => {
    const pc = pcode.get(f.va);
    const sem = pc ? analyzePCodeProcSemantics(pc) : analyzeNativeProcSemantics(img, an, f.va, f.end);
    return {
      key: f.fullName,
      name: f.name,
      kind: f.kind,
      va: f.va,
      size: f.end - f.va,
      argBytes: f.argBytes,
      isPCode: !!pc,
      insnCount: sem.insnCount,
      branchCount: sem.branchCount,
      callees: sem.callees,
      strings: sem.strings,
      fingerprint: sem.fingerprint,
    };
  });

  const controls: ControlDescriptor[] = [];
  for (const o of project.objects) {
    const pf = forms.get(o.index);
    if (!pf) continue;
    for (const c of pf.controls) {
      const k = c.arrayIndex !== undefined ? `${o.name}.${c.name}(${c.arrayIndex})` : `${o.name}.${c.name}`;
      controls.push({
        key: k,
        className: c.className,
        caption: c.caption ?? '',
        propCount: c.props.length,
        picCount: c.pictures.length,
      });
    }
  }

  const depSet = new Set<string>();
  for (const imp of img.imports) depSet.add(`import:${imp.dll.toLowerCase()}!${imp.name ?? `#${imp.ordinal}`}`);
  for (const d of project.declares) if (d.lib && d.func) depSet.add(`declare:${d.lib.toLowerCase()}!${d.func}`);
  for (const c of project.components) if (c.file || c.libName) depSet.add(`ocx:${(c.file || c.libName).toLowerCase()}`);

  const strSet = new Set<string>();
  for (const s of an.strings.values()) if (s.text.length >= 3 && s.text.length <= 200) strSet.add(s.text);

  const resources: ResourceDescriptor[] = listUnifiedResources(img, project, forms).map(r => ({
    key: `${r.source}:${r.type}:${r.name}`,
    size: r.size,
    mime: r.mime,
  }));

  return {
    fileName,
    sha256,
    projectName: project.projectName,
    compileMode: project.isPCode ? 'P-Code' : 'Native x86',
    sections: img.sections.map(s => ({ name: s.name, vsize: s.vsize, rawSize: s.rawSize })),
    procedures,
    controls,
    dependencies: [...depSet].sort(),
    strings: [...strSet].sort(),
    resources,
  };
}

export function compareDiffSnapshots(base: BinaryDiffSnapshot, target: BinaryDiffSnapshot): BinaryDiffReport {
  // Sections
  const baseSec = new Map(base.sections.map(s => [s.name, s]));
  const tgtSec = new Map(target.sections.map(s => [s.name, s]));
  const secAdded: string[] = [], secRemoved: string[] = [], secModified: { name: string; sizeDelta: number }[] = [];
  for (const [k, s] of tgtSec) {
    const b = baseSec.get(k);
    if (!b) secAdded.push(k);
    else if (s.rawSize !== b.rawSize || s.vsize !== b.vsize) secModified.push({ name: k, sizeDelta: s.rawSize - b.rawSize });
  }
  for (const k of baseSec.keys()) if (!tgtSec.has(k)) secRemoved.push(k);

  // Procedures & Events (matched by semantic key, analyzing CFG + calls + normalized opcodes/operands)
  const baseProcs = new Map(base.procedures.map(p => [p.key, p]));
  const tgtProcs = new Map(target.procedures.map(p => [p.key, p]));
  const procAdded: ProcDescriptor[] = [], procRemoved: ProcDescriptor[] = [], procModified: ProcModification[] = [];
  const evAdded: string[] = [], evRemoved: string[] = [], evModified: string[] = [];
  let unchangedCount = 0;

  for (const [k, tp] of tgtProcs) {
    const bp = baseProcs.get(k);
    if (!bp) {
      procAdded.push(tp);
      if (tp.kind === 'event') evAdded.push(k);
    } else {
      const reasons: string[] = [];
      const behavioralFlags: string[] = [];
      const baseCalleeSet = new Set(bp.callees);
      const tgtCalleeSet = new Set(tp.callees);
      const addedCallees = tp.callees.filter(c => !baseCalleeSet.has(c));
      const removedCallees = bp.callees.filter(c => !tgtCalleeSet.has(c));
      const baseStrSet = new Set(bp.strings);
      const tgtStrSet = new Set(tp.strings);
      const strChanged = tp.strings.some(s => !baseStrSet.has(s)) || bp.strings.some(s => !tgtStrSet.has(s));

      if (tp.branchCount !== bp.branchCount) {
        behavioralFlags.push('BRANCH_STRUCTURE_CHANGED');
        reasons.push(`branches ${bp.branchCount} -> ${tp.branchCount}`);
      }
      if (addedCallees.length) {
        behavioralFlags.push('ADDED_CALLS');
        reasons.push(`+${addedCallees.length} call(s)`);
      }
      if (removedCallees.length) {
        behavioralFlags.push('REMOVED_CALLS');
        reasons.push(`-${removedCallees.length} call(s)`);
      }
      if (strChanged) {
        behavioralFlags.push('STRING_REFS_CHANGED');
        reasons.push('string refs changed');
      }
      if (tp.argBytes !== bp.argBytes) {
        behavioralFlags.push('SIGNATURE_CHANGED');
        reasons.push(`argBytes ${bp.argBytes} -> ${tp.argBytes}`);
      }
      if (tp.fingerprint !== bp.fingerprint) {
        if (!behavioralFlags.length) behavioralFlags.push('OPCODE_LOGIC_CHANGED');
        reasons.push('normalized opcode/operand fingerprint changed');
      } else if (tp.size !== bp.size) {
        reasons.push(`size ${bp.size} -> ${tp.size}`);
      }

      if (reasons.length) {
        procModified.push({
          key: k,
          kind: tp.kind,
          baseVA: bp.va,
          targetVA: tp.va,
          sizeDelta: tp.size - bp.size,
          branchDelta: tp.branchCount - bp.branchCount,
          addedCallees,
          removedCallees,
          behavioralFlags,
          reasons,
        });
        if (tp.kind === 'event') evModified.push(k);
      } else {
        unchangedCount++;
      }
    }
  }
  for (const [k, bp] of baseProcs) {
    if (!tgtProcs.has(k)) {
      procRemoved.push(bp);
      if (bp.kind === 'event') evRemoved.push(k);
    }
  }

  // Controls
  const baseCtl = new Map(base.controls.map(c => [c.key, c]));
  const tgtCtl = new Map(target.controls.map(c => [c.key, c]));
  const ctlAdded: string[] = [], ctlRemoved: string[] = [], ctlModified: { key: string; detail: string }[] = [];
  for (const [k, tc] of tgtCtl) {
    const bc = baseCtl.get(k);
    if (!bc) ctlAdded.push(k);
    else if (bc.className !== tc.className || bc.caption !== tc.caption || bc.propCount !== tc.propCount || bc.picCount !== tc.picCount) {
      ctlModified.push({ key: k, detail: `props ${bc.propCount}->${tc.propCount}, pics ${bc.picCount}->${tc.picCount}${bc.caption !== tc.caption ? ', caption changed' : ''}` });
    }
  }
  for (const k of baseCtl.keys()) if (!tgtCtl.has(k)) ctlRemoved.push(k);

  // Dependencies
  const baseDep = new Set(base.dependencies);
  const tgtDep = new Set(target.dependencies);
  const depAdded = target.dependencies.filter(d => !baseDep.has(d));
  const depRemoved = base.dependencies.filter(d => !tgtDep.has(d));

  // Resources
  const baseRes = new Map(base.resources.map(r => [r.key, r]));
  const tgtRes = new Map(target.resources.map(r => [r.key, r]));
  const resAdded: string[] = [], resRemoved: string[] = [], resModified: { key: string; sizeDelta: number }[] = [];
  for (const [k, tr] of tgtRes) {
    const br = baseRes.get(k);
    if (!br) resAdded.push(k);
    else if (br.size !== tr.size) resModified.push({ key: k, sizeDelta: tr.size - br.size });
  }
  for (const k of baseRes.keys()) if (!tgtRes.has(k)) resRemoved.push(k);

  // Strings (capped list of 200 each for UI/MCP compactness)
  const baseStr = new Set(base.strings);
  const tgtStr = new Set(target.strings);
  const allAddedStr = target.strings.filter(s => !baseStr.has(s));
  const allRemovedStr = base.strings.filter(s => !tgtStr.has(s));

  return {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    base: { fileName: base.fileName, sha256: base.sha256, projectName: base.projectName, compileMode: base.compileMode },
    target: { fileName: target.fileName, sha256: target.sha256, projectName: target.projectName, compileMode: target.compileMode },
    identicalBinary: base.sha256.length === 64 && base.sha256 === target.sha256,
    sections: { added: secAdded, removed: secRemoved, modified: secModified },
    procedures: { added: procAdded, removed: procRemoved, modified: procModified, unchangedCount },
    events: { added: evAdded, removed: evRemoved, modified: evModified },
    controls: { added: ctlAdded, removed: ctlRemoved, modified: ctlModified },
    dependencies: { added: depAdded, removed: depRemoved },
    resources: { added: resAdded, removed: resRemoved, modified: resModified },
    strings: { added: allAddedStr.slice(0, 200), removed: allRemovedStr.slice(0, 200), addedCount: allAddedStr.length, removedCount: allRemovedStr.length },
  };
}
