// Project-wide VB6 Intelligence Graph: models Forms, Modules, Classes, UserControls,
// Procedures, Events, Controls, APIs, DLLs, OCX components, and Resources with
// evidence-backed typed edges and safe unreachable-candidate detection.

import type { Image } from '../pe/pe';
import type { VBProject } from '../vb/structures';
import type { Analysis } from '../analysis/analysis';
import type { ParsedForm } from '../vb/forms';
import type { ConfidenceLevel } from '../evidence/model';
import { decode, isCall } from '../x86/decoder';

export type ProjectNodeKind =
  | 'form'
  | 'module'
  | 'class'
  | 'usercontrol'
  | 'procedure'
  | 'event'
  | 'control'
  | 'api'
  | 'dll'
  | 'ocx'
  | 'resource';

export type ProjectEdgeKind =
  | 'OWNS'
  | 'CALLS'
  | 'REFERENCES'
  | 'HANDLES_EVENT'
  | 'USES_CONTROL'
  | 'IMPORTS'
  | 'DEPENDS_ON'
  | 'ACCESSES_RESOURCE';

export interface ProjectGraphNode {
  id: string;
  label: string;
  kind: ProjectNodeKind;
  va?: number;
  obj?: number;
  detail?: string;
  inDegree: number;
  outDegree: number;
  /** Zero static callers (excluding Sub Main & event handlers); never claimed as confirmed dead code. */
  unreachableCandidate?: boolean;
}

export interface ProjectGraphEdge {
  from: string;
  to: string;
  kind: ProjectEdgeKind;
  evidenceRule: string;
  confidence: ConfidenceLevel;
}

export interface ProjectGraph {
  nodes: ProjectGraphNode[];
  edges: ProjectGraphEdge[];
  summary: {
    nodeCount: number;
    edgeCount: number;
    unreachableCandidateCount: number;
    byNodeKind: Record<string, number>;
    byEdgeKind: Record<string, number>;
  };
}

export function buildProjectGraph(
  img: Image,
  project: VBProject,
  an: Analysis,
  forms: Map<number, ParsedForm>,
): ProjectGraph {
  const nodeMap = new Map<string, ProjectGraphNode>();
  const edgeSeen = new Set<string>();
  const edges: ProjectGraphEdge[] = [];

  const addNode = (n: Omit<ProjectGraphNode, 'inDegree' | 'outDegree'>) => {
    if (!nodeMap.has(n.id)) nodeMap.set(n.id, { ...n, inDegree: 0, outDegree: 0 });
    return n.id;
  };
  const addEdge = (from: string, to: string, kind: ProjectEdgeKind, evidenceRule: string, confidence: ConfidenceLevel) => {
    if (from === to || !nodeMap.has(from) || !nodeMap.has(to)) return;
    const key = `${from}|${kind}|${to}`;
    if (edgeSeen.has(key)) return;
    edgeSeen.add(key);
    edges.push({ from, to, kind, evidenceRule, confidence });
  };

  // 1. VB Objects (Forms, Modules, Classes, UserControls)
  const objNodeId = (idx: number) => `obj:${idx}`;
  for (const o of project.objects) {
    const kind: ProjectNodeKind =
      o.kind === 'Form' || o.kind === 'MDIForm' ? 'form' :
      o.kind === 'UserControl' ? 'usercontrol' :
      o.kind === 'Class' ? 'class' : 'module';
    addNode({ id: objNodeId(o.index), label: o.name, kind, va: o.infoVA || undefined, obj: o.index, detail: o.kind });

    // Controls owned by Form/UserControl
    const pf = forms.get(o.index);
    if (pf) {
      for (const c of pf.controls) {
        if (c === pf.root) continue;
        const ctlLabel = c.arrayIndex !== undefined ? `${c.name}(${c.arrayIndex})` : c.name;
        const cid = addNode({ id: `ctl:${o.index}:${c.name}`, label: `${o.name}.${ctlLabel}`, kind: 'control', obj: o.index, detail: c.className });
        addEdge(objNodeId(o.index), cid, 'USES_CONTROL', 'CTL_INTRINSIC_DECODED', c.typeCode === 0xff ? 'MEDIUM' : 'HIGH');
        if (c.pictures.length > 0) {
          const rid = addNode({ id: `res:frx:${o.index}:${c.name}`, label: `${o.name}.${c.name} (${c.pictures.length} pic)`, kind: 'resource', obj: o.index, detail: 'FRX Picture' });
          addEdge(cid, rid, 'ACCESSES_RESOURCE', 'FORM_DECODED_CLEAN', 'HIGH');
        }
      }
    }
  }

  // 2. ActiveX / OCX Components
  for (const comp of project.components) {
    if (!comp.libName && !comp.file) continue;
    const label = comp.file || comp.libName;
    addNode({ id: `ocx:${label.toLowerCase()}`, label, kind: 'ocx', detail: comp.guid || comp.libName });
  }

  // 3. DLLs & Win32 API Declares
  const declareNodeByStub = new Map<number, string>();
  for (const d of project.declares) {
    if (!d.lib || !d.func) continue;
    const dllId = addNode({ id: `dll:${d.lib.toLowerCase()}`, label: d.lib, kind: 'dll' });
    const apiId = addNode({ id: `api:${d.lib.toLowerCase()}!${d.func}`, label: `${d.lib}!${d.func}`, kind: 'api', va: d.entryVA || d.va, detail: d.lib });
    addEdge(apiId, dllId, 'DEPENDS_ON', 'DECL_EXACT_NAME_UNTYPED', 'HIGH');
    if (d.entryVA) declareNodeByStub.set(d.entryVA, apiId);
  }

  // PE Imports (DLL dependencies)
  for (const imp of img.imports) {
    addNode({ id: `dll:${imp.dll.toLowerCase()}`, label: imp.dll, kind: 'dll', detail: 'PE Import' });
  }

  // 4. Procedures & Events
  const procNodeId = (va: number) => `proc:${va}`;
  const staticCallersCount = new Map<number, number>();
  for (const f of an.funcs) {
    const isEvent = f.kind === 'event';
    const pid = addNode({
      id: procNodeId(f.va),
      label: f.fullName,
      kind: isEvent ? 'event' : 'procedure',
      va: f.va,
      obj: f.obj >= 0 ? f.obj : undefined,
      detail: `${f.kind}${f.attributionGuess ? ' (heuristic)' : ''}`,
    });
    if (f.obj >= 0 && nodeMap.has(objNodeId(f.obj))) {
      addEdge(objNodeId(f.obj), pid, 'OWNS', f.attributionGuess ? 'PROC_HEURISTIC_ATTR' : 'PROC_VB_METADATA', f.attributionGuess ? 'LOW' : 'HIGH');
    }
    if (isEvent && f.obj >= 0 && f.ctl) {
      const ctlId = `ctl:${f.obj}:${f.ctl}`;
      if (nodeMap.has(ctlId)) {
        addEdge(pid, ctlId, 'HANDLES_EVENT', /_Event\d+$/.test(f.name) ? 'EV_UNTYPED_EVENT' : 'EV_TYPED_EVENT', /_Event\d+$/.test(f.name) ? 'MEDIUM' : 'HIGH');
      }
    }
  }

  // 5. Call & API XRefs
  for (const [targetVA, xrefs] of an.xrefs) {
    const targetProc = an.funcByVA.get(targetVA);
    const targetApi = declareNodeByStub.get(targetVA);
    for (const x of xrefs) {
      if (x.kind !== 'call' && x.kind !== 'jmp') continue;
      const caller = an.funcByVA.get(x.func);
      if (!caller) continue;
      const fromId = procNodeId(caller.va);
      if (targetProc && targetProc.va !== caller.va) {
        addEdge(fromId, procNodeId(targetProc.va), 'CALLS', 'PROC_CALLGRAPH_DISCOVERED', 'HIGH');
        staticCallersCount.set(targetProc.va, (staticCallersCount.get(targetProc.va) ?? 0) + 1);
      } else if (targetApi) {
        addEdge(fromId, targetApi, 'IMPORTS', 'DECL_EXACT_NAME_UNTYPED', 'HIGH');
      }
    }
  }

  // 5b. Intra-object COM vtable virtual calls (Native x86 `call dword ptr [reg + vtableOffset]`)
  if (!project.isPCode && img.bytes.length > 0) {
    const methodsByObj = new Map<number, Map<number, number>>();
    for (const o of project.objects) {
      if (!o.methods?.length) continue;
      const mMap = new Map<number, number>();
      for (const m of o.methods) {
        if (m.vtableOffset >= (o.vtableBase || 0x1c) && m.targetVA && an.funcByVA.has(m.targetVA)) {
          mMap.set(m.vtableOffset, m.targetVA);
        }
      }
      if (mMap.size) methodsByObj.set(o.index, mMap);
    }
    for (const f of an.funcs) {
      const mMap = methodsByObj.get(f.obj);
      if (!mMap) continue;
      const startOff = img.offsetOf(f.va);
      if (startOff < 0) continue;
      let curVA = f.va;
      const endVA = Math.min(f.end, f.va + 0x20000);
      while (curVA < endVA) {
        const off = img.offsetOf(curVA);
        if (off < 0 || off >= img.bytes.length) break;
        const ins = decode(img.bytes, off, curVA);
        if (!ins || ins.len <= 0) break;
        if (isCall(ins) && ins.ops[0]?.t === 'm' && ins.ops[0].base && !ins.ops[0].idx && ins.ops[0].disp) {
          const tgtVA = mMap.get(ins.ops[0].disp);
          if (tgtVA && tgtVA !== f.va) {
            addEdge(procNodeId(f.va), procNodeId(tgtVA), 'CALLS', 'PROC_CALLGRAPH_DISCOVERED', 'MEDIUM');
            staticCallersCount.set(tgtVA, (staticCallersCount.get(tgtVA) ?? 0) + 1);
          }
        }
        curVA += ins.len;
      }
    }
  }

  // 6. PE Resources
  for (let i = 0; i < img.resources.length; i++) {
    const r = img.resources[i];
    addNode({ id: `res:pe:${i}`, label: `${r.type}/${r.name}`, kind: 'resource', va: img.imageBase + r.rva, detail: `${r.size.toLocaleString()} bytes` });
  }

  // Compute degrees & unreachable candidates (never labeled as confirmed dead code)
  for (const e of edges) {
    nodeMap.get(e.from)!.outDegree++;
    nodeMap.get(e.to)!.inDegree++;
  }

  let unreachableCandidateCount = 0;
  for (const f of an.funcs) {
    // Entry points, event handlers, and COM vtable methods (Form/Class/UserControl) can be invoked via vtable/IDispatch
    if (f.kind === 'main' || f.kind === 'event' || f.kind === 'method') continue;
    const callers = staticCallersCount.get(f.va) ?? 0;
    if (callers === 0) {
      const n = nodeMap.get(procNodeId(f.va));
      if (n) { n.unreachableCandidate = true; unreachableCandidateCount++; }
    }
  }

  const nodes = [...nodeMap.values()];
  const byNodeKind: Record<string, number> = {};
  const byEdgeKind: Record<string, number> = {};
  for (const n of nodes) byNodeKind[n.kind] = (byNodeKind[n.kind] ?? 0) + 1;
  for (const e of edges) byEdgeKind[e.kind] = (byEdgeKind[e.kind] ?? 0) + 1;

  return {
    nodes,
    edges,
    summary: { nodeCount: nodes.length, edgeCount: edges.length, unreachableCandidateCount, byNodeKind, byEdgeKind },
  };
}
