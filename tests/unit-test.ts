// Checks of the decompiler's output passes that need no sample binary (run in CI):
//   npx tsx tests/unit-test.ts
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { selectCases, type Line } from '../src/core/decompiler/native';
import { negate, printE, type E } from '../src/core/decompiler/ir';
import { declareLocals, exprType, apiStruct, inferLocalTypes, inferParamSpecs } from '../src/core/decompiler/types';
import { VB_CLASSES_BY_EVENT_GUID, VB_CLASSES_BY_NAME, INTERFACES_BY_GUID, lookupMember, BUNDLED_TYPELIBS } from '../src/core/data/vbclasses';
import pcodeOpcodes from '../src/core/data/pcode-opcodes.json';
import { buildFrmWithFrx, formatDeclareStatement, generateWin32ApiModule, resolveOcxHeader } from '../src/core/vb/reconstructor';
import { exportEvidenceCsv, exportEvidenceJson } from '../src/core/evidence/export';
import { CONFIDENCE_RULES, summarizeEvidence, type EvidenceItem } from '../src/core/evidence/model';
import { runSemanticBenchmark } from '../src/core/benchmark/runner';
import { formatCorpusMarkdown, summarizeCorpus, verifyCorpusGroundTruth, type CorpusBinaryMetrics } from '../src/core/benchmark/corpus';
import { PCodeSimulator } from '../src/core/tracing/simulator';
import { NativeSymbolicTracer } from '../src/core/tracing/nativeSymbolic';
import { listAllRuntimeFunctions, lookupRuntimeFunction } from '../src/core/runtime/intelligence';
import type { PCodeProc } from '../src/core/pcode/pcode';
import { SNAPSHOT_SCHEMA_VERSION, decodeSnapshot, encodeSnapshot, migrateSnapshot, sha256Hex, verifyBinaryMatch, type AnalysisProjectSnapshot } from '../src/core/database/schema';
import { buildProjectGraph } from '../src/core/graph/projectGraph';
import { listUnifiedResources } from '../src/core/resources/explorer';
import { compareDiffSnapshots, type BinaryDiffSnapshot } from '../src/core/diff/binaryDiff';
import { generateAnalysisReport } from '../src/core/evidence/report';
import type { Image } from '../src/core/pe/pe';
import type { Analysis } from '../src/core/analysis/analysis';
import type { ParsedForm } from '../src/core/vb/forms';
import type { FormControl } from '../src/core/vb/forms';
import type { VBObject, VBProject } from '../src/core/vb/structures';

let n = 0;
const ok = (name: string, fn: () => void) => { fn(); n++; console.log('ok ', name); };
const L = (indent: number, text: string): Line => ({ indent, text });
const text = (ls: Line[]) => ls.map(l => '  '.repeat(l.indent) + l.text).join('\n');

ok('ElseIf chain on one variable becomes Select Case', () => {
  const out = selectCases([
    L(1, 'If x = 1 Then'), L(2, 'a'), L(1, 'ElseIf x = 2 Or x = 3 Then'), L(2, 'b'), L(1, 'ElseIf x = "q" Then'), L(2, 'c'), L(1, 'Else'), L(2, 'd'), L(1, 'End If'),
  ]);
  assert.equal(text(out), [
    '  Select Case x', '    Case 1', '      a', '    Case 2, 3', '      b', '    Case "q"', '      c', '    Case Else', '      d', '  End Select',
  ].join('\n'));
});

ok('mixed conditions stay If / ElseIf', () => {
  const src = [L(1, 'If x = 1 Then'), L(2, 'a'), L(1, 'ElseIf y = 2 Then'), L(2, 'b'), L(1, 'ElseIf x = 3 Then'), L(2, 'c'), L(1, 'End If')];
  assert.equal(text(selectCases(src.map(l => ({ ...l })))), text(src));
});

ok('two arms are not worth a Select Case', () => {
  const src = [L(1, 'If x = 1 Then'), L(2, 'a'), L(1, 'ElseIf x = 2 Then'), L(2, 'b'), L(1, 'End If')];
  assert.equal(text(selectCases(src.map(l => ({ ...l })))), text(src));
});

ok('" Or " inside a string literal is not a split point', () => {
  const out = selectCases([L(1, 'If s = "a Or b" Then'), L(2, 'a'), L(1, 'ElseIf s = "c" Then'), L(2, 'b'), L(1, 'ElseIf s = "d" Then'), L(2, 'c'), L(1, 'End If')]);
  assert.equal(out[1].text, 'Case "a Or b"');
});

const v = (n: string): E => ({ k: 'v', n });
const c = (x: number): E => ({ k: 'c', v: x });
const cmp = (op: string, l: E, r: E): E => ({ k: 'b', op, l, r });

ok('negating a compound condition uses De Morgan', () => {
  const e: E = { k: 'b', op: 'Or', l: cmp('<>', v('a'), c(1)), r: cmp('<>', v('b'), c(2)) };
  assert.equal(printE(negate(e)), 'a = 1 And b = 2');
});

ok('negating a non-comparison keeps Not', () => {
  const e: E = { k: 'b', op: 'Or', l: v('a'), r: cmp('=', v('b'), c(2)) };
  assert.match(printE(negate(e)), /^Not /);
});

ok('expression types', () => {
  const t = (e: E) => exprType(e, () => undefined);
  assert.equal(t({ k: 's', v: 'x' }), 'String');
  assert.equal(t({ k: 'call', f: 'Left$', args: [] }), 'String');
  assert.equal(t({ k: 'call', f: 'CLng', args: [] }), 'Long');
  assert.equal(t({ k: 'b', op: '-', l: { k: 'call', f: 'Len', args: [] }, r: c(1) }), 'Long');
  assert.equal(t(cmp('=', v('a'), c(1))), 'Boolean');
  assert.equal(t({ k: 'b', op: '&', l: v('a'), r: v('b') }), 'String');
});

ok('Dim lines and loop counter names', () => {
  const out = declareLocals([L(1, 'For var_14 = 0 To var_1C'), L(2, 'var_20 = var_20 & "x"'), L(1, 'Next var_14')],
    new Map([['var_20', { type: 'String', array: false }], ['var_1C', { type: 'Long', array: false }]]), /^var_[0-9A-F]+$/);
  assert.deepEqual(out.map(l => l.text), ['Dim i As Long', 'Dim var_1C As Long', 'Dim var_20 As String', '', 'For i = 0 To var_1C', 'var_20 = var_20 & "x"', 'Next i']);
});

ok('loop counter rename keeps string literals and taken names', () => {
  const out = declareLocals([L(1, 'For var_14 = 0 To 3'), L(2, 'i = "var_14"'), L(1, 'Next var_14')], new Map(), /^var_[0-9A-F]+$/);
  assert.deepEqual(out.map(l => l.text).slice(-3), ['For j = 0 To 3', 'i = "var_14"', 'Next j']);
});

ok('Win32 structure arguments', () => {
  assert.equal(apiStruct('CreateProcessA', 8), 'STARTUPINFO');
  assert.equal(apiStruct('CreateProcessW', 9), 'PROCESS_INFORMATION');
  assert.equal(apiStruct('GetThreadContext', 1), 'CONTEXT');
  assert.equal(apiStruct('MessageBoxA', 0), undefined);
});

ok('common ActiveX controls are built in', () => {
  assert.ok(BUNDLED_TYPELIBS.length >= 20);
  const ws = VB_CLASSES_BY_EVENT_GUID['{248DD893-BB45-11CF-9ABC-0080C7E7B78D}'];
  assert.equal(ws?.name, 'Winsock');
  assert.ok(ws.events.includes('DataArrival'));
  assert.equal(VB_CLASSES_BY_NAME.CommonDialog?.dispids['1']?.name, 'FileName');
  // the VB5 common controls keep their own layout next to the VB6 ones
  assert.ok(VB_CLASSES_BY_NAME.TreeView && VB_CLASSES_BY_NAME['ComctlLib.TreeView']);
  assert.notEqual(VB_CLASSES_BY_NAME.TreeView.eventsGuid, VB_CLASSES_BY_NAME['ComctlLib.TreeView'].eventsGuid);
  const iws = INTERFACES_BY_GUID['{248DD892-BB45-11CF-9ABC-0080C7E7B78D}'];
  assert.ok(iws);
  const names = [...iws.byOffset.values()].flat().map(m => m.name);
  assert.ok(names.includes('SendData') && names.includes('Connect'));
  assert.ok(lookupMember(iws, [...iws.byOffset.keys()].sort((a, b) => b - a)[0]));
});

ok('P-Code opcode table reflects visualbasic 0.7.2 sizes and formats', () => {
  const tables = pcodeOpcodes as unknown as [number, string, string, number, number, string, number][][];
  assert.equal(tables.length, 6);
  assert.deepEqual(tables[2][0x64].slice(0, 3), [3, 'LitVar_Null', '%a']);
  assert.deepEqual(tables[4][0x8c].slice(0, 3), [5, 'NextEachVar', '%a %l']);
  assert.deepEqual(tables[4][0x96].slice(0, 3), [-1, 'OnGoto', '%L']);
  assert.deepEqual(tables[4][0xc3].slice(0, 3), [11, 'LitVarCy', '%a %4 %4']);
  assert.deepEqual(tables[4][0xc5].slice(0, 3), [11, 'LitVarDate', '%a %4 %4']);
});

ok('reconstructor builds binary .frx with valid picture/list offsets, Win32 APIs, and OCX headers', () => {
  const bmp = new Uint8Array([0x42, 0x4d, 0x10, 0x00, 0x00, 0x00]);
  const root: FormControl = {
    name: 'Form1', typeCode: 13, className: 'VB.Form', cId: 0, offset: 0,
    props: [{ name: 'Caption', value: '"Hello"' }, { name: 'Icon', value: '"(6 bytes)"' }],
    pictures: [{ prop: 'Icon', mime: 'image/bmp', bytes: bmp, offset: 0 }],
    children: [{
      name: 'List1', typeCode: 8, className: 'VB.ListBox', cId: 1, offset: 0,
      props: [{ name: 'List', value: '"Alpha", "Beta"' }],
      pictures: [], children: [],
    }],
  };
  const proj = { projectName: 'Proj1', components: [] } as unknown as VBProject;
  const obj = { name: 'Form1' } as unknown as VBObject;
  const res = buildFrmWithFrx(proj, obj, root, 'Form1.frx');
  assert.ok(res.frx && res.frx.length > bmp.length + 12);
  assert.match(res.frm, /Icon\s+=\s+"Form1\.frx":0000/);
  assert.match(res.frm, /List\s+=\s+"Form1\.frx":0012/);
  // Verify 'lt\0\0' signature at offset 4
  assert.equal(res.frx[4], 0x6c);
  assert.equal(res.frx[5], 0x74);

  const decl = formatDeclareStatement({ lib: 'user32', func: 'SendMessageA' });
  assert.equal(decl.vbName, 'SendMessage');
  assert.match(decl.line, /Alias "SendMessageA" \(ByVal hwnd As Long/);
  const mod = generateWin32ApiModule([{ lib: 'kernel32', func: 'Sleep' }, { lib: 'kernel32', func: 'Sleep' }]);
  assert.equal(mod.match(/Declare Sub Sleep/g)?.length, 1);

  assert.equal(resolveOcxHeader('MSComctlLib.ListView', 'Proj1')?.vbp, 'Object={831FDD16-0C5C-11D2-A9FC-0000F8754DA1}#2.0#0; MSCOMCTL.OCX');
});

ok('evidence provenance rules, CSV/JSON export, and semantic benchmark pass', () => {
  for (const rule of Object.values(CONFIDENCE_RULES)) {
    if (rule.isHeuristic) assert.notEqual(rule.status, 'EXACT', `Heuristic rule ${rule.rule_id} must not be EXACT`);
  }
  const sample: EvidenceItem[] = [{
    id: 'proc:00401000', entity_name: 'Form1.Form_Load', source_address: 0x00401000, source_type: 'typelib',
    procedure_address: 0x00401000, evidence_type: 'event', evidence_description: 'Event bound at 0x00401000',
    confidence_level: 'HIGH', reconstruction_status: 'EXACT', related_addresses: [0x00401100],
    validation_status: 'VERIFIED', rule_id: 'EV_TYPED_EVENT', note: 'Checked, "ok"',
  }];
  const sum = summarizeEvidence(sample);
  assert.equal(sum.total, 1);
  assert.equal(sum.byStatus.EXACT, 1);
  assert.equal(sum.byValidation.VERIFIED, 1);
  const csv = exportEvidenceCsv(sample);
  assert.match(csv, /^id,entity_name,/);
  assert.match(csv, /"Checked, ""ok"""/);
  const json = JSON.parse(exportEvidenceJson(sample, { fileName: 'test.exe' }));
  assert.equal(json.schemaVersion, 1);
  assert.equal(json.items[0].source_address_hex, '0x00401000');

  const bench = runSemanticBenchmark();
  assert.equal(bench.metrics.failedCount, 0);
  assert.ok(bench.metrics.exactCount >= 9);
});

ok('P-Code simulator executes arithmetic, branches, stubs, breakpoints, and flags unsupported opcodes', () => {
  const proc: PCodeProc = {
    va: 0x00401000, size: 32, rtmi: 0x00401020, name: 'TestSub', fullName: 'Mod1.TestSub',
    kind: 'proc', obj: 0, argBytes: 0, frameSize: 16, constPool: 0, rows: [],
    insns: [
      { va: 0x00401000, off: 0, len: 3, mn: 'LitI2', cat: 'load_lit', pops: 0, pushes: 1, lead: -1, ops: [{ k: '2', v: 10, text: '10' }] },
      { va: 0x00401003, off: 3, len: 3, mn: 'LitI2', cat: 'load_lit', pops: 0, pushes: 1, lead: -1, ops: [{ k: '2', v: 32, text: '32' }] },
      { va: 0x00401006, off: 6, len: 1, mn: 'AddI2', cat: 'arith', pops: 2, pushes: 1, lead: -1, ops: [] },
      { va: 0x00401007, off: 7, len: 3, mn: 'FStI2', cat: 'store_frame', pops: 1, pushes: 0, lead: -1, ops: [{ k: 'a', v: -4, text: 'var_4' }] },
      { va: 0x0040100a, off: 10, len: 3, mn: 'LitStr', cat: 'load_lit', pops: 0, pushes: 1, lead: -1, ops: [{ k: 's', v: 0, text: '"vb6"' }] },
      { va: 0x0040100d, off: 13, len: 5, mn: 'ImpAdCallI4', cat: 'call', pops: -1, pushes: 1, lead: -1, ops: [{ k: 'x', v: 0, v2: 4, text: 'rtcUpperCaseBstr, 4' }] },
      { va: 0x00401012, off: 18, len: 3, mn: 'FStStr', cat: 'store_frame', pops: 1, pushes: 0, lead: -1, ops: [{ k: 'a', v: -8, text: 'var_8' }] },
      { va: 0x00401015, off: 21, len: 5, mn: 'ImpAdCallI4', cat: 'call', pops: -1, pushes: 1, lead: -1, ops: [{ k: 'x', v: 1, v2: 0, text: 'CustomExternalApi, 0' }] },
      { va: 0x0040101a, off: 26, len: 3, mn: 'FStI4', cat: 'store_frame', pops: 1, pushes: 0, lead: -1, ops: [{ k: 'a', v: -12, text: 'var_C' }] },
      { va: 0x0040101d, off: 29, len: 1, mn: 'ExitProc', cat: 'return', pops: 0, pushes: 0, lead: -1, ops: [] },
    ],
  };
  const map = new Map([[proc.va, proc]]);
  const sim = new PCodeSimulator(map, proc.va, { breakpoints: [0x0040100a] });
  const stBp = sim.continueRun();
  assert.equal(stBp.status, 'BREAKPOINT');
  assert.equal(stBp.locals['var_4']?.value, 42);
  const stEnd = sim.continueRun();
  assert.equal(stEnd.status, 'FINISHED');
  assert.equal(stEnd.locals['var_8']?.value, 'VB6'); // handled UCase stub
  assert.equal(stEnd.locals['var_C']?.kind, 'symbolic'); // unstubbed external call stays symbolic

  // Unsupported opcode must report UNSUPPORTED explicitly
  const unsupProc: PCodeProc = {
    ...proc, va: 0x00402000, insns: [
      { va: 0x00402000, off: 0, len: 1, mn: 'FutureUnknownOp', cat: '', pops: 0, pushes: 0, lead: -1, ops: [] },
    ],
  };
  const sim2 = new PCodeSimulator(new Map([[unsupProc.va, unsupProc]]), unsupProc.va);
  const stUnsup = sim2.stepInto();
  assert.equal(stUnsup.status, 'UNSUPPORTED');
  assert.deepEqual(stUnsup.unsupportedOpcodes, ['FutureUnknownOp']);
});

ok('persistent analysis snapshot: SHA-256, gzip .vblens round-trip, migration, and mismatch detection', () => {
  const abc = new TextEncoder().encode('abc');
  assert.equal(sha256Hex(abc), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

  const snap: AnalysisProjectSnapshot = {
    schemaVersion: SNAPSHOT_SCHEMA_VERSION,
    savedAt: '2026-12-30T00:00:00.000Z',
    binary: { fileName: 'app.exe', fileSize: 1024, sha256: sha256Hex(abc), imageBase: 0x400000, entryPoint: 0x401000, isDll: false, isPCode: false, projectName: 'App', projectDescription: '' },
    sections: [], objects: [],
    annotations: { renames: [[0x401000, 'MainLoop']], comments: [[0x401010, 'init']], evidenceReviews: [['proc:00401000', { status: 'VERIFIED' }]] },
    evidenceSummary: { total: 1, byConfidence: { HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0 }, byStatus: { EXACT: 1, RECONSTRUCTED: 0, INFERRED: 0, APPROXIMATE: 0, UNRESOLVED: 0 }, byValidation: { UNREVIEWED: 0, VERIFIED: 1, CORRECTED: 0, DISPUTED: 0 }, byType: { procedure: 1 } },
    stats: { procedures: 1, strings: 0, imports: 0, declares: 0, forms: 0, resources: 0 },
  };
  const bytes = encodeSnapshot(snap);
  const restored = decodeSnapshot(bytes);
  assert.deepEqual(restored.annotations.renames, [[0x401000, 'MainLoop']]);
  assert.equal(verifyBinaryMatch(restored, sha256Hex(abc)).matches, true);
  assert.equal(verifyBinaryMatch(restored, '0'.repeat(64)).matches, false);
  const migrated = migrateSnapshot({ binary: { fileName: 'old.exe', sha256: 'a'.repeat(64) } });
  assert.equal(migrated.schemaVersion, SNAPSHOT_SCHEMA_VERSION);
});

ok('project intelligence graph & unified resource explorer build typed edges and validate bounds', () => {
  const fakeImg = {
    imageBase: 0x400000,
    bytes: new Uint8Array(256),
    imports: [{ dll: 'MSVBVM60.DLL', name: 'ThunRTMain', ordinal: null, iatVA: 0x402000 }],
    resources: [{ type: 'MANIFEST', name: '1', lang: 1033, rva: 0x10, size: 16 }, { type: 'RCDATA', name: 'BAD', lang: 1033, rva: 0x99999, size: 100 }],
    offsetOf: (va: number) => (va >= 0x400000 && va < 0x400100 ? va - 0x400000 : -1),
  } as unknown as Image;
  const fakeProj = {
    projectName: 'App',
    objects: [{ index: 0, name: 'Form1', kind: 'Form', infoVA: 0x401000, formDataVA: 0x400020, controls: [], methods: [], pcodeMethodCount: 0 }],
    components: [],
    declares: [{ index: 0, lib: 'user32', func: 'MessageBoxA', va: 0x401500, entryVA: 0x401510, type: 0 }],
  } as unknown as VBProject;
  const f1 = { va: 0x401100, end: 0x401120, name: 'Form_Load', fullName: 'Form1.Form_Load', kind: 'event', obj: 0, argBytes: 0, aliases: [] };
  const f2 = { va: 0x401200, end: 0x401220, name: 'Helper', fullName: 'Form1.Helper', kind: 'proc', obj: 0, argBytes: 0, aliases: [] };
  const fakeAn = {
    funcs: [f1, f2],
    funcByVA: new Map([[f1.va, f1], [f2.va, f2]]),
    xrefs: new Map([[0x401510, [{ from: 0x401110, kind: 'call', func: f1.va }]]]),
  } as unknown as Analysis;
  const forms = new Map<number, ParsedForm>();
  const g = buildProjectGraph(fakeImg, fakeProj, fakeAn, forms);
  assert.ok(g.edges.some(e => e.kind === 'IMPORTS' && e.to === 'api:user32!MessageBoxA'));
  assert.equal(g.nodes.find(n => n.id === `proc:${f2.va}`)?.unreachableCandidate, true);
  assert.equal(g.nodes.find(n => n.id === `proc:${f1.va}`)?.unreachableCandidate, undefined);

  const res = listUnifiedResources(fakeImg, fakeProj, forms);
  assert.equal(res.length, 2);
  assert.equal(res[0].valid, true);
  assert.equal(res[1].valid, false);
});

ok('semantic binary diff matches shifted VAs, detects behavioral flags, and analysis report separates exact vs inferred items', () => {
  const base: BinaryDiffSnapshot = {
    fileName: 'v1.exe', sha256: '1'.repeat(64), projectName: 'App', compileMode: 'P-Code',
    sections: [{ name: '.text', vsize: 4096, rawSize: 4096 }],
    procedures: [
      { key: 'Form1.Form_Load', name: 'Form_Load', kind: 'event', va: 0x401000, size: 40, argBytes: 4, isPCode: true, insnCount: 10, branchCount: 1, callees: ['user32!MessageBoxA'], strings: ['Hello'], fingerprint: 'aaaa' },
      { key: 'Mod1.Check', name: 'Check', kind: 'proc', va: 0x401080, size: 32, argBytes: 0, isPCode: false, insnCount: 8, branchCount: 1, callees: [], strings: [], fingerprint: '1111' },
      { key: 'Mod1.OldSub', name: 'OldSub', kind: 'proc', va: 0x401100, size: 20, argBytes: 0, isPCode: true, insnCount: 5, branchCount: 0, callees: [], strings: [], fingerprint: 'bbbb' },
    ],
    controls: [{ key: 'Form1.cmdOk', className: 'VB.CommandButton', caption: 'OK', propCount: 5, picCount: 0 }],
    dependencies: ['declare:user32!MessageBoxA'],
    strings: ['Hello'],
    resources: [{ key: 'pe_rsrc:MANIFEST:MANIFEST #1', size: 100, mime: 'application/xml' }],
  };
  const target: BinaryDiffSnapshot = {
    ...base,
    fileName: 'v2.exe', sha256: '2'.repeat(64),
    procedures: [
      // Shifted VA (0x402000 vs 0x401000) but identical semantic fingerprint -> unchanged!
      { key: 'Form1.Form_Load', name: 'Form_Load', kind: 'event', va: 0x402000, size: 40, argBytes: 4, isPCode: true, insnCount: 10, branchCount: 1, callees: ['user32!MessageBoxA'], strings: ['Hello'], fingerprint: 'aaaa' },
      // Same size (32) but branch count & callee changed -> behavioral flags detected!
      { key: 'Mod1.Check', name: 'Check', kind: 'proc', va: 0x402080, size: 32, argBytes: 0, isPCode: false, insnCount: 9, branchCount: 2, callees: ['kernel32!Sleep'], strings: [], fingerprint: '2222' },
      { key: 'Mod1.NewSub', name: 'NewSub', kind: 'proc', va: 0x402200, size: 30, argBytes: 0, isPCode: true, insnCount: 7, branchCount: 1, callees: [], strings: [], fingerprint: 'cccc' },
    ],
    dependencies: ['declare:user32!MessageBoxA', 'declare:kernel32!Sleep'],
  };
  const diff = compareDiffSnapshots(base, target);
  assert.equal(diff.identicalBinary, false);
  assert.equal(diff.procedures.unchangedCount, 1);
  assert.equal(diff.procedures.added.map(p => p.key).join(','), 'Mod1.NewSub');
  assert.equal(diff.procedures.removed.map(p => p.key).join(','), 'Mod1.OldSub');
  assert.equal(diff.procedures.modified.length, 1);
  assert.ok(diff.procedures.modified[0].behavioralFlags.includes('BRANCH_STRUCTURE_CHANGED'));
  assert.ok(diff.procedures.modified[0].behavioralFlags.includes('ADDED_CALLS'));
  assert.deepEqual(diff.dependencies.added, ['declare:kernel32!Sleep']);

  const html = generateAnalysisReport({
    fileName: 'v1.exe', fileSize: 1024, sha256: '1'.repeat(64), projectName: 'App', compileMode: 'P-Code', vbVersion: 6,
    objectCount: 1, procedureCount: 2, controlCount: 1, declareCount: 1, resourceCount: 1,
    evidenceItems: [],
    evidenceSummary: { total: 0, byConfidence: { HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 }, byStatus: { EXACT: 0, RECONSTRUCTED: 0, INFERRED: 0, APPROXIMATE: 0, UNRESOLVED: 0 }, byValidation: { UNREVIEWED: 0, VERIFIED: 0, CORRECTED: 0, DISPUTED: 0 }, byType: {} },
    graphSummary: { nodeCount: 2, edgeCount: 1, unreachableCandidateCount: 0, byNodeKind: {}, byEdgeKind: {} },
  }, 'html');
  assert.match(html, /<!doctype html>/i);
  assert.match(html, /EXACT Facts/);
});

ok('MCP server registers exactly 38 unique tools across tools.ts and apptools.ts', () => {
  const src = readFileSync('mcp/tools.ts', 'utf8') + '\n' + readFileSync('mcp/apptools.ts', 'utf8');
  const names = [...src.matchAll(/server\.registerTool\(\s*'([^']+)'/g)].map(m => m[1]);
  assert.equal(names.length, 38, `Expected 38 MCP tools, found ${names.length}`);
  assert.equal(new Set(names).size, 38, 'Duplicate MCP tool names found');
});

ok('Native x86 Symbolic Tracer evaluates registers, flags, branches, breakpoints, and Force Skip overrides', () => {
  // push ebp; mov ebp, esp; mov eax, 10; add eax, 32; cmp eax, 42; je +2; xor eax, eax; pop ebp; ret
  const code = new Uint8Array([
    0x55,                         // push ebp
    0x89, 0xe5,                   // mov ebp, esp
    0xb8, 0x0a, 0x00, 0x00, 0x00, // mov eax, 10
    0x83, 0xc0, 0x20,             // add eax, 32
    0x83, 0xf8, 0x2a,             // cmp eax, 42
    0x74, 0x02,                   // je +2 (skips xor eax, eax)
    0x31, 0xc0,                   // xor eax, eax
    0x5d,                         // pop ebp
    0xc3,                         // ret
  ]);
  const tracer = NativeSymbolicTracer.fromBytes(code, 0x401000, 'Mod1.Calc');
  const fin = tracer.continueRun();
  assert.equal(fin.status, 'FINISHED');
  assert.equal(fin.regs.eax.kind, 'const');
  assert.equal(fin.regs.eax.value, 42);
  assert.equal(fin.flags.zf, true);
  assert.equal(fin.branchConditions.length, 1);
  assert.equal(fin.branchConditions[0].decision, 'TAKEN');

  // Test Force Skip override on the je instruction (VA 0x401000 + 14 = 0x40100E)
  tracer.reset();
  tracer.setBranchOverride(0x40100e, false);
  const fin2 = tracer.continueRun();
  assert.equal(fin2.status, 'FINISHED');
  assert.equal(fin2.regs.eax.value, 0);
  assert.equal(fin2.branchConditions[0].decision, 'NOT_TAKEN');

  // Test breakpoint stop before cmp (0x40100B)
  tracer.reset();
  tracer.setBranchOverride(0x40100e, null);
  tracer.toggleBreakpoint(0x40100b);
  const bpState = tracer.continueRun();
  assert.equal(bpState.status, 'BREAKPOINT');
  assert.equal(bpState.currentVA, 0x40100b);
  assert.equal(bpState.regs.eax.value, 42);
});

ok('VB6 Runtime Intelligence resolves MSVBVM60/50 exports by name and ordinal with risk tags and relations', () => {
  const all = listAllRuntimeFunctions();
  assert.ok(all.length >= 600, `Expected >=600 MSVBVM exports, got ${all.length}`);
  const shell = lookupRuntimeFunction(600, 6);
  assert.equal(shell?.name, 'rtcShell');
  assert.equal(shell?.riskTag, 'PROCESS_EXEC');
  assert.equal(shell?.curated, true);
  const putMem4 = lookupRuntimeFunction('MSVBVM60.DLL!PutMem4');
  assert.equal(putMem4?.vb6Ordinal, 307);
  assert.equal(putMem4?.riskTag, 'MEMORY_UNSAFE');
  assert.ok(putMem4?.related.includes('GetMem4'));
  const varPtr = lookupRuntimeFunction('#644');
  assert.equal(varPtr?.name, 'VarPtr');
});

ok('Advanced Type Recovery infers COM ProgID, SAFEARRAY elements, ByRef params, VarPtr aliasing, and UDT fields', () => {
  const stmts = [
    { k: 'assign' as const, va: 0x401000, dst: { k: 'v' as const, n: 'var_10' }, src: { k: 'call' as const, f: 'CreateObject', args: [{ k: 's' as const, v: 'Scripting.FileSystemObject' }] }, set: true },
    { k: 'assign' as const, va: 0x401004, dst: { k: 'v' as const, n: 'var_14' }, src: { k: 'call' as const, f: 'Split', args: [{ k: 'v' as const, n: 'arg_8' }, { k: 's' as const, v: ';' }] } },
    { k: 'assign' as const, va: 0x401008, dst: { k: 'v' as const, n: 'var_18' }, src: { k: 'call' as const, f: 'VarPtr', args: [{ k: 'v' as const, n: 'var_1C' }] } },
    { k: 'assign' as const, va: 0x40100c, dst: { k: 'mc' as const, o: { k: 'v' as const, n: 'var_20' }, n: 'field_0', args: [] }, src: { k: 'call' as const, f: 'CLng', args: [] } },
    { k: 'assign' as const, va: 0x401010, dst: { k: 'mc' as const, o: { k: 'v' as const, n: 'var_20' }, n: 'field_4', args: [] }, src: { k: 's' as const, v: 'hello' } },
    { k: 'assign' as const, va: 0x401014, dst: { k: 'v' as const, n: 'arg_8' }, src: { k: 's' as const, v: 'out' } },
    { k: 'assign' as const, va: 0x401018, dst: { k: 'v' as const, n: 'var_24' }, src: { k: 'b' as const, op: '+', l: { k: 'v' as const, n: 'arg_C' }, r: { k: 'c' as const, v: 1 } } },
  ];
  const locals = inferLocalTypes(stmts, [], n => n.startsWith('var_'), () => undefined);
  assert.equal(locals.get('var_10')?.comProgId, 'Scripting.FileSystemObject');
  assert.equal(locals.get('var_14')?.array, true);
  assert.equal(locals.get('var_14')?.type, 'String');
  assert.equal(locals.get('var_18')?.type, 'Long');
  assert.equal(locals.get('var_1C')?.pointerAliased, true);
  assert.deepEqual(locals.get('var_20')?.udtFields, [{ offset: 0, type: 'Long' }, { offset: 4, type: 'String' }]);

  const params = inferParamSpecs(stmts, [], ['arg_8', 'arg_C'], () => undefined);
  assert.deepEqual(params[0], { name: 'arg_8', passing: 'ByRef', type: 'String', array: false });
  assert.equal(params[1].name, 'arg_C');
  assert.equal(params[1].passing, undefined);

  const decl = declareLocals(
    [L(1, 'Set var_10 = CreateObject("Scripting.FileSystemObject")'), L(1, 'var_14 = Split(arg_8, ";")'), L(1, 'var_20.field_4 = "hello"')],
    locals,
    /^var_[0-9A-F]+$/,
  );
  assert.match(decl[0].text, /Dim var_10 As Object\s+' COM: Scripting\.FileSystemObject/);
  assert.match(decl[1].text, /Dim var_14\(\) As String/);
  assert.match(decl[2].text, /UDT fields: \+0x00 Long, \+0x04 String/);
});

ok('Real Binary Corpus Benchmark validates ground-truth manifest and formats Markdown report', () => {
  const sample: CorpusBinaryMetrics = {
    fileName: 'App.exe', filePath: 'App.exe', fileSize: 65536, status: 'EVALUATED',
    sha256: 'a'.repeat(64), vbVersion: 6, compileMode: 'Native x86', analysisMs: 42,
    forms: { formCount: 2, controlCount: 30, decodeErrors: 0, cleanRate: 1, embeddedPictures: 3, frxSerializedCount: 2 },
    decompilation: { totalProcedures: 40, sampledProcedures: 40, decompileErrors: 0, cleanRate: 1, namedProceduresRate: 0.9, typedLocalsCount: 25, typedParamsCount: 12, gotoCount: 2, unresolvedLines: 0 },
    runtimeAndEvidence: { runtimeExportsUsed: 35, flaggedRuntimeApis: 2, evidenceExact: 50, evidenceReconstructed: 40, evidenceInferred: 5, evidenceUnresolved: 0, invalidResourceBounds: 0 },
  };
  const gt = verifyCorpusGroundTruth(
    sample,
    { fileName: 'App.exe', expectedCompileMode: 'Native x86', minForms: 2, minControls: 20, expectedSymbols: ['Form_Load'], expectedDeclares: ['MessageBoxA'] },
    new Set(['form_load']),
    new Set(['messageboxa']),
  );
  assert.equal(gt.passed, true);
  sample.groundTruth = gt;
  const rep = summarizeCorpus([sample]);
  const md = formatCorpusMarkdown(rep);
  assert.match(md, /VBLens Real Binary Corpus Benchmark Report/);
  assert.match(md, /`App\.exe` \| VB6 Native x86 \| 2 \(0\) \| 30/);
  assert.match(md, /\| PASS \|/);
});

console.log(`\n${n} checks passed`);
