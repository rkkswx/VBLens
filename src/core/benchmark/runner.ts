// Reproducible semantic benchmark harness for VBLens.
// Evaluates ground-truth cases across Native control flow/IR/types, P-Code opcodes,
// Form/.frx reconstruction, and Evidence provenance integrity.
//
// Strict scoring rules:
// - Approximate output MUST NOT count as exact.
// - Unsupported/unresolved items are tracked explicitly.

import { selectCases, type Line } from '../decompiler/native';
import { negate, printE, type E } from '../decompiler/ir';
import { declareLocals, exprType, inferLocalTypes, inferParamSpecs } from '../decompiler/types';
import { buildFrmWithFrx, formatDeclareStatement, resolveOcxHeader } from '../vb/reconstructor';
import { CONFIDENCE_RULES } from '../evidence/model';
import type { FormControl } from '../vb/forms';
import type { VBObject, VBProject } from '../vb/structures';
import pcodeOpcodes from '../data/pcode-opcodes.json';

export type BenchmarkCategory =
  | 'control_flow'
  | 'expression'
  | 'type_recovery'
  | 'pcode_encoding'
  | 'gui_reconstruction'
  | 'api_reconstruction'
  | 'evidence_integrity';

export type BenchmarkOutcome = 'EXACT' | 'APPROXIMATE' | 'UNSUPPORTED' | 'FAILED';

export interface BenchmarkCaseResult {
  id: string;
  category: BenchmarkCategory;
  name: string;
  outcome: BenchmarkOutcome;
  detail?: string;
}

export interface BenchmarkMetrics {
  totalCases: number;
  exactCount: number;
  approximateCount: number;
  unsupportedCount: number;
  failedCount: number;
  exactRate: number;
  unsupportedRate: number;
  falseReconstructionRate: number;
  byCategory: Record<string, { total: number; exact: number; approximate: number; unsupported: number; failed: number }>;
}

export interface BenchmarkReport {
  schemaVersion: 1;
  generatedAt: string;
  metrics: BenchmarkMetrics;
  cases: BenchmarkCaseResult[];
}

interface BenchmarkCase {
  id: string;
  category: BenchmarkCategory;
  name: string;
  run: () => { outcome: BenchmarkOutcome; detail?: string };
}

const L = (indent: number, text: string): Line => ({ indent, text });
const textOf = (ls: Line[]) => ls.map(l => '  '.repeat(l.indent) + l.text).join('\n');

const GROUND_TRUTH_CASES: BenchmarkCase[] = [
  {
    id: 'cf_select_case_multi_arm',
    category: 'control_flow',
    name: 'ElseIf chain on single variable collapses to Select Case',
    run: () => {
      const out = selectCases([
        L(1, 'If x = 1 Then'), L(2, 'a'),
        L(1, 'ElseIf x = 2 Or x = 3 Then'), L(2, 'b'),
        L(1, 'ElseIf x = "q" Then'), L(2, 'c'),
        L(1, 'Else'), L(2, 'd'),
        L(1, 'End If'),
      ]);
      const expected = [
        '  Select Case x',
        '    Case 1', '      a',
        '    Case 2, 3', '      b',
        '    Case "q"', '      c',
        '    Case Else', '      d',
        '  End Select',
      ].join('\n');
      return textOf(out) === expected ? { outcome: 'EXACT' } : { outcome: 'FAILED', detail: textOf(out) };
    },
  },
  {
    id: 'cf_keep_mixed_elseif',
    category: 'control_flow',
    name: 'Mixed-variable ElseIf chain preserved as If/ElseIf',
    run: () => {
      const src = [L(1, 'If x = 1 Then'), L(2, 'a'), L(1, 'ElseIf y = 2 Then'), L(2, 'b'), L(1, 'ElseIf x = 3 Then'), L(2, 'c'), L(1, 'End If')];
      const out = selectCases(src.map(l => ({ ...l })));
      return textOf(out) === textOf(src) ? { outcome: 'EXACT' } : { outcome: 'FAILED' };
    },
  },
  {
    id: 'expr_demorgan_negation',
    category: 'expression',
    name: 'Compound inequality negation applies De Morgan cleanly',
    run: () => {
      const e: E = {
        k: 'b', op: 'Or',
        l: { k: 'b', op: '<>', l: { k: 'v', n: 'a' }, r: { k: 'c', v: 1 } },
        r: { k: 'b', op: '<>', l: { k: 'v', n: 'b' }, r: { k: 'c', v: 2 } },
      };
      const got = printE(negate(e));
      return got === 'a = 1 And b = 2' ? { outcome: 'EXACT' } : { outcome: 'FAILED', detail: got };
    },
  },
  {
    id: 'type_expr_inference',
    category: 'type_recovery',
    name: 'Expression type recovery for String, Long, and Boolean ops',
    run: () => {
      const t = (e: E) => exprType(e, () => undefined);
      const ok =
        t({ k: 's', v: 'abc' }) === 'String' &&
        t({ k: 'call', f: 'CLng', args: [] }) === 'Long' &&
        t({ k: 'b', op: '=', l: { k: 'v', n: 'a' }, r: { k: 'c', v: 1 } }) === 'Boolean' &&
        t({ k: 'b', op: '&', l: { k: 'v', n: 'a' }, r: { k: 'v', n: 'b' } }) === 'String';
      return ok ? { outcome: 'EXACT' } : { outcome: 'FAILED' };
    },
  },
  {
    id: 'type_local_loop_counter',
    category: 'type_recovery',
    name: 'Local variable declaration & loop counter renaming',
    run: () => {
      const out = declareLocals(
        [L(1, 'For var_14 = 0 To var_1C'), L(2, 'var_20 = var_20 & "x"'), L(1, 'Next var_14')],
        new Map([['var_20', { type: 'String', array: false }], ['var_1C', { type: 'Long', array: false }]]),
        /^var_[0-9A-F]+$/,
      );
      const got = out.map(l => l.text).join('|');
      const exp = 'Dim i As Long|Dim var_1C As Long|Dim var_20 As String||For i = 0 To var_1C|var_20 = var_20 & "x"|Next i';
      return got === exp ? { outcome: 'EXACT' } : { outcome: 'FAILED', detail: got };
    },
  },
  {
    id: 'pcode_072_encoding',
    category: 'pcode_encoding',
    name: 'P-Code 0.7.2 table sizes and variable operand formats',
    run: () => {
      const tables = pcodeOpcodes as unknown as [number, string, string, number, number, string, number][][];
      const ok =
        tables.length === 6 &&
        tables[2][0x64][0] === 3 &&
        tables[4][0x8c][0] === 5 &&
        tables[4][0x96][0] === -1 && tables[4][0x96][2] === '%L' &&
        tables[4][0xc3][0] === 11 &&
        tables[4][0xc5][0] === 11;
      return ok ? { outcome: 'EXACT' } : { outcome: 'FAILED' };
    },
  },
  {
    id: 'gui_frx_binary_offsets',
    category: 'gui_reconstruction',
    name: 'Form .frx picture & list serialization produces valid hex offsets',
    run: () => {
      const bmp = new Uint8Array([0x42, 0x4d, 0x10, 0x00, 0x00, 0x00]);
      const root: FormControl = {
        name: 'Form1', typeCode: 13, className: 'VB.Form', cId: 0, offset: 0,
        props: [{ name: 'Icon', value: '"(6 bytes)"' }],
        pictures: [{ prop: 'Icon', mime: 'image/bmp', bytes: bmp, offset: 0 }],
        children: [{
          name: 'List1', typeCode: 8, className: 'VB.ListBox', cId: 1, offset: 0,
          props: [{ name: 'List', value: '"One", "Two"' }],
          pictures: [], children: [],
        }],
      };
      const res = buildFrmWithFrx(
        { projectName: 'Proj1', components: [] } as unknown as VBProject,
        { name: 'Form1' } as unknown as VBObject,
        root,
        'Form1.frx',
      );
      const ok = !!res.frx && /Icon\s+=\s+"Form1\.frx":0000/.test(res.frm) && /List\s+=\s+"Form1\.frx":0012/.test(res.frm);
      return ok ? { outcome: 'EXACT' } : { outcome: 'FAILED' };
    },
  },
  {
    id: 'api_win32_signature_and_ocx',
    category: 'api_reconstruction',
    name: 'Curated Win32 Declare and ActiveX OCX header resolution',
    run: () => {
      const d = formatDeclareStatement({ lib: 'user32', func: 'SendMessageA' });
      const ocx = resolveOcxHeader('MSComctlLib.ListView', 'Proj1');
      const ok = d.vbName === 'SendMessage' && /Alias "SendMessageA"/.test(d.line) && ocx?.vbp.includes('MSCOMCTL.OCX');
      return ok ? { outcome: 'EXACT' } : { outcome: 'FAILED' };
    },
  },
  {
    id: 'evidence_no_heuristic_exact',
    category: 'evidence_integrity',
    name: 'No heuristic confidence rule is ever labeled EXACT',
    run: () => {
      const bad = Object.values(CONFIDENCE_RULES).filter(r => r.isHeuristic && r.status === 'EXACT');
      return bad.length === 0 ? { outcome: 'EXACT' } : { outcome: 'FAILED', detail: bad.map(b => b.rule_id).join(', ') };
    },
  },
  {
    id: 'type_advanced_com_safearray_byref_udt',
    category: 'type_recovery',
    name: 'Advanced Type Recovery for COM ProgID, SAFEARRAY, ByRef, VarPtr, and UDT fields',
    run: () => {
      const stmts = [
        { k: 'assign' as const, va: 0x401000, dst: { k: 'v' as const, n: 'var_10' }, src: { k: 'call' as const, f: 'CreateObject', args: [{ k: 's' as const, v: 'WScript.Shell' }] }, set: true },
        { k: 'assign' as const, va: 0x401004, dst: { k: 'v' as const, n: 'var_14' }, src: { k: 'call' as const, f: 'Split', args: [{ k: 'v' as const, n: 'arg_8' }, { k: 's' as const, v: ',' }] } },
        { k: 'assign' as const, va: 0x401008, dst: { k: 'v' as const, n: 'arg_8' }, src: { k: 's' as const, v: 'updated' } },
        { k: 'assign' as const, va: 0x40100c, dst: { k: 'mc' as const, o: { k: 'v' as const, n: 'var_20' }, n: 'field_4', args: [] }, src: { k: 's' as const, v: 'name' } },
      ];
      const locals = inferLocalTypes(stmts, [], n => n.startsWith('var_'), () => undefined);
      const params = inferParamSpecs(stmts, [], ['arg_8'], () => undefined);
      const ok =
        locals.get('var_10')?.comProgId === 'WScript.Shell' &&
        locals.get('var_14')?.array === true && locals.get('var_14')?.type === 'String' &&
        locals.get('var_20')?.udtFields?.[0]?.offset === 4 && locals.get('var_20')?.udtFields?.[0]?.type === 'String' &&
        params[0]?.passing === 'ByRef' && params[0]?.type === 'String';
      return ok ? { outcome: 'EXACT' } : { outcome: 'FAILED' };
    },
  },
];

export function runSemanticBenchmark(): BenchmarkReport {
  const cases: BenchmarkCaseResult[] = GROUND_TRUTH_CASES.map(c => {
    try {
      const r = c.run();
      return { id: c.id, category: c.category, name: c.name, outcome: r.outcome, detail: r.detail };
    } catch (e) {
      return { id: c.id, category: c.category, name: c.name, outcome: 'FAILED', detail: (e as Error).message };
    }
  });

  const byCategory: BenchmarkMetrics['byCategory'] = {};
  let exactCount = 0, approximateCount = 0, unsupportedCount = 0, failedCount = 0;

  for (const r of cases) {
    const bucket = byCategory[r.category] ??= { total: 0, exact: 0, approximate: 0, unsupported: 0, failed: 0 };
    bucket.total++;
    if (r.outcome === 'EXACT') { exactCount++; bucket.exact++; }
    else if (r.outcome === 'APPROXIMATE') { approximateCount++; bucket.approximate++; }
    else if (r.outcome === 'UNSUPPORTED') { unsupportedCount++; bucket.unsupported++; }
    else { failedCount++; bucket.failed++; }
  }

  const totalCases = cases.length;
  return {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    metrics: {
      totalCases,
      exactCount,
      approximateCount,
      unsupportedCount,
      failedCount,
      exactRate: totalCases ? exactCount / totalCases : 0,
      unsupportedRate: totalCases ? unsupportedCount / totalCases : 0,
      falseReconstructionRate: totalCases ? failedCount / totalCases : 0,
      byCategory,
    },
    cases,
  };
}
