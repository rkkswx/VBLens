// Semantic, address-independent Binary & Procedure Diff for VB5/VB6 executables.
// Matches objects, procedures, events, forms/controls, dependencies, strings, and
// resources by semantic identity rather than raw virtual addresses.

import type { Image } from '../pe/pe';
import type { VBProject } from '../vb/structures';
import type { Analysis } from '../analysis/analysis';
import type { ParsedForm } from '../vb/forms';
import type { PCodeProc } from '../pcode/pcode';
import { listUnifiedResources } from '../resources/explorer';

export interface ProcDescriptor {
  key: string; // semantic identity: fullName
  name: string;
  kind: string;
  va: number;
  size: number;
  argBytes: number;
  isPCode: boolean;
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

function quickFingerprint(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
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
    let fp: string;
    if (pc) {
      // Semantic P-Code fingerprint: sequence of mnemonics (independent of shifted addresses)
      fp = quickFingerprint(pc.insns.map(i => i.mn).join(';'));
    } else {
      // Native fingerprint: size + argBytes + kind
      fp = `${f.end - f.va}:${f.argBytes}:${f.kind}`;
    }
    return {
      key: f.fullName,
      name: f.name,
      kind: f.kind,
      va: f.va,
      size: f.end - f.va,
      argBytes: f.argBytes,
      isPCode: !!pc,
      fingerprint: fp,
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

  // Procedures & Events (matched by semantic key, ignoring shifted VAs)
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
      if (tp.size !== bp.size) reasons.push(`size ${bp.size} -> ${tp.size}`);
      if (tp.argBytes !== bp.argBytes) reasons.push(`argBytes ${bp.argBytes} -> ${tp.argBytes}`);
      if (tp.fingerprint !== bp.fingerprint) reasons.push('semantic fingerprint changed');
      if (reasons.length) {
        procModified.push({ key: k, kind: tp.kind, baseVA: bp.va, targetVA: tp.va, sizeDelta: tp.size - bp.size, reasons });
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
