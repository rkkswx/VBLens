// Real Binary Corpus Benchmark Evaluator (100% static-only).
// Evaluates VB5/VB6 Native x86 and P-Code executables on reproducible reconstruction
// quality metrics (form parsing, .frx serialization, decompilation cleanliness,
// type recovery yield, CFG goto density, runtime intelligence, provenance distribution,
// and optional ground-truth manifest assertions) without ever executing target binaries.

import { Session } from '../session';
import { buildFrmWithFrx } from '../vb/reconstructor';

export interface CorpusGroundTruthEntry {
  /** Match by lowercase fileName or exact SHA-256. */
  fileName?: string;
  sha256?: string;
  expectedCompileMode?: 'Native x86' | 'P-Code';
  expectedVbVersion?: 5 | 6;
  minForms?: number;
  minControls?: number;
  minProcedures?: number;
  expectedSymbols?: string[];
  expectedDeclares?: string[];
}

export interface GroundTruthCheckResult {
  passed: boolean;
  checks: { name: string; expected: string; actual: string; ok: boolean }[];
}

export interface CorpusBinaryMetrics {
  fileName: string;
  filePath: string;
  status: 'EVALUATED' | 'SKIPPED_NON_VB' | 'ERROR';
  skipOrErrorReason?: string;
  sha256?: string;
  fileSize: number;
  vbVersion?: number;
  compileMode?: 'Native x86' | 'P-Code';
  analysisMs?: number;
  forms?: {
    formCount: number;
    controlCount: number;
    decodeErrors: number;
    cleanRate: number;
    embeddedPictures: number;
    frxSerializedCount: number;
  };
  decompilation?: {
    totalProcedures: number;
    sampledProcedures: number;
    decompileErrors: number;
    cleanRate: number;
    namedProceduresRate: number;
    typedLocalsCount: number;
    typedParamsCount: number;
    gotoCount: number;
    unresolvedLines: number;
  };
  runtimeAndEvidence?: {
    runtimeExportsUsed: number;
    flaggedRuntimeApis: number;
    evidenceExact: number;
    evidenceReconstructed: number;
    evidenceInferred: number;
    evidenceUnresolved: number;
    invalidResourceBounds: number;
  };
  groundTruth?: GroundTruthCheckResult;
}

export interface CorpusBenchmarkReport {
  generatedAt: string;
  totalFilesScanned: number;
  evaluatedCount: number;
  skippedNonVbCount: number;
  errorCount: number;
  aggregate: {
    nativeCount: number;
    pcodeCount: number;
    totalForms: number;
    totalControls: number;
    totalFormErrors: number;
    totalProcedures: number;
    totalSampledDecompiled: number;
    totalDecompileErrors: number;
    totalTypedLocals: number;
    totalTypedParams: number;
    groundTruthPassed: number;
    groundTruthFailed: number;
  };
  binaries: CorpusBinaryMetrics[];
}

export function verifyCorpusGroundTruth(
  m: CorpusBinaryMetrics,
  expected: CorpusGroundTruthEntry,
  symbolNames: Set<string>,
  declareNames: Set<string>,
): GroundTruthCheckResult {
  const checks: { name: string; expected: string; actual: string; ok: boolean }[] = [];
  if (expected.expectedCompileMode) {
    checks.push({
      name: 'compileMode',
      expected: expected.expectedCompileMode,
      actual: m.compileMode ?? 'unknown',
      ok: m.compileMode === expected.expectedCompileMode,
    });
  }
  if (expected.expectedVbVersion !== undefined) {
    checks.push({
      name: 'vbVersion',
      expected: String(expected.expectedVbVersion),
      actual: String(m.vbVersion ?? 'unknown'),
      ok: m.vbVersion === expected.expectedVbVersion,
    });
  }
  if (expected.minForms !== undefined) {
    const got = m.forms?.formCount ?? 0;
    checks.push({ name: 'minForms', expected: `>= ${expected.minForms}`, actual: String(got), ok: got >= expected.minForms });
  }
  if (expected.minControls !== undefined) {
    const got = m.forms?.controlCount ?? 0;
    checks.push({ name: 'minControls', expected: `>= ${expected.minControls}`, actual: String(got), ok: got >= expected.minControls });
  }
  if (expected.minProcedures !== undefined) {
    const got = m.decompilation?.totalProcedures ?? 0;
    checks.push({ name: 'minProcedures', expected: `>= ${expected.minProcedures}`, actual: String(got), ok: got >= expected.minProcedures });
  }
  for (const sym of expected.expectedSymbols ?? []) {
    const found = symbolNames.has(sym.toLowerCase());
    checks.push({ name: `symbol:${sym}`, expected: 'present', actual: found ? 'present' : 'missing', ok: found });
  }
  for (const decl of expected.expectedDeclares ?? []) {
    const found = declareNames.has(decl.toLowerCase());
    checks.push({ name: `declare:${decl}`, expected: 'present', actual: found ? 'present' : 'missing', ok: found });
  }
  return { passed: checks.every(c => c.ok), checks };
}

export function evaluateBinaryBytes(
  bytes: Uint8Array,
  fileName: string,
  filePath: string,
  opts?: { maxDecompileProcs?: number; groundTruth?: CorpusGroundTruthEntry[] },
): CorpusBinaryMetrics {
  const maxProcs = Math.max(1, opts?.maxDecompileProcs ?? 60);
  const t0 = Date.now();
  let session: Session;
  try {
    session = new Session(bytes, fileName);
  } catch (e) {
    const msg = (e as Error).message || String(e);
    const isNonVb = /not a (pe|valid|visual basic)|does not look like a visual basic|no "vb5!"|no vb5\/vb6|missing|dos|pe32\+|64-bit/i.test(msg);
    return {
      fileName,
      filePath,
      fileSize: bytes.length,
      status: isNonVb ? 'SKIPPED_NON_VB' : 'ERROR',
      skipOrErrorReason: msg,
    };
  }

  if (!session.project.headerVA) {
    return {
      fileName,
      filePath,
      fileSize: bytes.length,
      status: 'SKIPPED_NON_VB',
      skipOrErrorReason: 'No VB5/VB6 header (ThunRTMain) found',
    };
  }

  const compileMode: 'Native x86' | 'P-Code' = session.project.isPCode ? 'P-Code' : 'Native x86';

  // Form & .frx metrics
  let controlCount = 0;
  let formDecodeErrors = 0;
  let embeddedPictures = 0;
  let frxSerializedCount = 0;
  for (const [objIdx, pf] of session.forms) {
    controlCount += pf.controls.length;
    formDecodeErrors += pf.errors.length;
    for (const c of pf.controls) embeddedPictures += c.pictures.length;
    const obj = session.project.objects.find(o => o.index === objIdx);
    if (obj && pf.root) {
      const built = buildFrmWithFrx(session.project, obj, pf.root, `${obj.name}.frx`);
      if (built.frx && built.frx.length > 0) frxSerializedCount++;
    }
  }
  const formCount = session.forms.size;
  const formCleanRate = formCount === 0 ? 1 : Number((((formCount - Math.min(formCount, formDecodeErrors)) / formCount)).toFixed(4));

  // Decompilation sample metrics
  const allFuncs = session.an.funcs;
  const namedCount = allFuncs.filter(f => !/^(sub|proc|fn)_[0-9A-Fa-f]+$/.test(f.name)).length;
  const sampled = allFuncs.slice(0, maxProcs);
  let decompileErrors = 0;
  let typedLocalsCount = 0;
  let typedParamsCount = 0;
  let gotoCount = 0;
  let unresolvedLines = 0;

  for (const f of sampled) {
    try {
      const doc = session.decompile(f.va);
      if (doc.errors.length) decompileErrors++;
      const paramMatches = doc.header.match(/\bAs [A-Za-z_]\w*/g);
      // Exclude trailing function return type when counting parameter types
      const headerArgs = doc.header.slice(doc.header.indexOf('('), doc.header.lastIndexOf(')') + 1);
      const argTypes = headerArgs.match(/\bAs [A-Za-z_]\w*/g);
      if (argTypes) typedParamsCount += argTypes.length;
      else void paramMatches;

      for (const line of doc.lines) {
        if (/^Dim .+ As (?!Variant\b)/.test(line.text)) typedLocalsCount++;
        if (/\bGoTo\b/.test(line.text)) gotoCount++;
        if (/unresolved|unknown opcode|decompilation failed/i.test(line.text)) unresolvedLines++;
      }
    } catch {
      decompileErrors++;
    }
  }

  const sampledCount = sampled.length;
  const decompileCleanRate = sampledCount === 0 ? 1 : Number(((sampledCount - decompileErrors) / sampledCount).toFixed(4));
  const namedProceduresRate = allFuncs.length === 0 ? 1 : Number((namedCount / allFuncs.length).toFixed(4));

  // Runtime & Evidence metrics
  const { profile } = session.runtimeIntel();
  const ev = session.evidence();
  const resources = session.resources();

  const metrics: CorpusBinaryMetrics = {
    fileName,
    filePath,
    fileSize: bytes.length,
    status: 'EVALUATED',
    sha256: session.sha256,
    vbVersion: session.project.vbVersion ?? 6,
    compileMode,
    analysisMs: Date.now() - t0,
    forms: {
      formCount,
      controlCount,
      decodeErrors: formDecodeErrors,
      cleanRate: formCleanRate,
      embeddedPictures,
      frxSerializedCount,
    },
    decompilation: {
      totalProcedures: allFuncs.length,
      sampledProcedures: sampledCount,
      decompileErrors,
      cleanRate: decompileCleanRate,
      namedProceduresRate,
      typedLocalsCount,
      typedParamsCount,
      gotoCount,
      unresolvedLines,
    },
    runtimeAndEvidence: {
      runtimeExportsUsed: profile.totalUsed,
      flaggedRuntimeApis: profile.flagged.length,
      evidenceExact: ev.summary.byStatus.EXACT,
      evidenceReconstructed: ev.summary.byStatus.RECONSTRUCTED,
      evidenceInferred: ev.summary.byStatus.INFERRED,
      evidenceUnresolved: ev.summary.byStatus.UNRESOLVED,
      invalidResourceBounds: resources.filter(r => !r.valid).length,
    },
  };

  // Optional ground-truth manifest check
  if (opts?.groundTruth?.length) {
    const gt = opts.groundTruth.find(
      g => (g.sha256 && g.sha256.toLowerCase() === session.sha256.toLowerCase()) ||
        (g.fileName && g.fileName.toLowerCase() === fileName.toLowerCase()),
    );
    if (gt) {
      const symSet = new Set<string>([
        ...allFuncs.map(f => f.name.toLowerCase()),
        ...allFuncs.map(f => f.fullName.toLowerCase()),
        ...session.project.objects.map(o => o.name.toLowerCase()),
      ]);
      const declSet = new Set<string>(session.project.declares.map(d => d.func.toLowerCase()));
      metrics.groundTruth = verifyCorpusGroundTruth(metrics, gt, symSet, declSet);
    }
  }

  return metrics;
}

export function summarizeCorpus(binaries: CorpusBinaryMetrics[]): CorpusBenchmarkReport {
  const evaluated = binaries.filter(b => b.status === 'EVALUATED');
  const agg = {
    nativeCount: evaluated.filter(b => b.compileMode === 'Native x86').length,
    pcodeCount: evaluated.filter(b => b.compileMode === 'P-Code').length,
    totalForms: evaluated.reduce((s, b) => s + (b.forms?.formCount ?? 0), 0),
    totalControls: evaluated.reduce((s, b) => s + (b.forms?.controlCount ?? 0), 0),
    totalFormErrors: evaluated.reduce((s, b) => s + (b.forms?.decodeErrors ?? 0), 0),
    totalProcedures: evaluated.reduce((s, b) => s + (b.decompilation?.totalProcedures ?? 0), 0),
    totalSampledDecompiled: evaluated.reduce((s, b) => s + (b.decompilation?.sampledProcedures ?? 0), 0),
    totalDecompileErrors: evaluated.reduce((s, b) => s + (b.decompilation?.decompileErrors ?? 0), 0),
    totalTypedLocals: evaluated.reduce((s, b) => s + (b.decompilation?.typedLocalsCount ?? 0), 0),
    totalTypedParams: evaluated.reduce((s, b) => s + (b.decompilation?.typedParamsCount ?? 0), 0),
    groundTruthPassed: evaluated.filter(b => b.groundTruth?.passed === true).length,
    groundTruthFailed: evaluated.filter(b => b.groundTruth?.passed === false).length,
  };
  return {
    generatedAt: new Date().toISOString(),
    totalFilesScanned: binaries.length,
    evaluatedCount: evaluated.length,
    skippedNonVbCount: binaries.filter(b => b.status === 'SKIPPED_NON_VB').length,
    errorCount: binaries.filter(b => b.status === 'ERROR').length,
    aggregate: agg,
    binaries,
  };
}

export function formatCorpusMarkdown(report: CorpusBenchmarkReport): string {
  const lines: string[] = [
    '# VBLens Real Binary Corpus Benchmark Report',
    '',
    `- **Generated:** ${report.generatedAt}`,
    `- **Files Scanned:** ${report.totalFilesScanned} (${report.evaluatedCount} VB5/VB6 evaluated, ${report.skippedNonVbCount} non-VB skipped, ${report.errorCount} errors)`,
    `- **Compile Modes:** ${report.aggregate.nativeCount} Native x86 · ${report.aggregate.pcodeCount} P-Code`,
    `- **Forms & Controls:** ${report.aggregate.totalForms} forms, ${report.aggregate.totalControls} controls, ${report.aggregate.totalFormErrors} form decode errors`,
    `- **Decompilation:** ${report.aggregate.totalSampledDecompiled}/${report.aggregate.totalProcedures} sampled procedures (${report.aggregate.totalDecompileErrors} errors), ${report.aggregate.totalTypedLocals} typed locals, ${report.aggregate.totalTypedParams} typed params`,
    '',
    '| Binary | Mode | Forms (Errs) | Controls | Procs (Sampled) | Clean % | Typed Locals/Params | Flagged MSVBVM | Evidence (EXACT/INF) | Ground Truth |',
    '|---|---|---:|---:|---:|---:|---:|---:|---:|---|',
  ];
  for (const b of report.binaries) {
    if (b.status !== 'EVALUATED') {
      lines.push(`| \`${b.fileName}\` | ${b.status} | — | — | — | — | — | — | — | ${b.skipOrErrorReason ?? ''} |`);
      continue;
    }
    const f = b.forms!;
    const d = b.decompilation!;
    const r = b.runtimeAndEvidence!;
    const gt = b.groundTruth ? (b.groundTruth.passed ? 'PASS' : 'FAIL') : '—';
    lines.push(
      `| \`${b.fileName}\` | VB${b.vbVersion} ${b.compileMode} | ${f.formCount} (${f.decodeErrors}) | ${f.controlCount} | ${d.totalProcedures} (${d.sampledProcedures}) | ${(d.cleanRate * 100).toFixed(1)}% | ${d.typedLocalsCount} / ${d.typedParamsCount} | ${r.flaggedRuntimeApis} | ${r.evidenceExact} / ${r.evidenceInferred} | ${gt} |`,
    );
  }
  return lines.join('\n') + '\n';
}
