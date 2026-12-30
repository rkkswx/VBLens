// CLI entrypoint for VBLens Real Binary Corpus Benchmark (100% static-only):
//   npm run benchmark:corpus -- <file-or-dir> [...] [--limit 60] [--manifest gt.json] [--out report.md] [--json report.json]

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, extname, join, resolve } from 'node:path';
import {
  evaluateBinaryBytes,
  formatCorpusMarkdown,
  summarizeCorpus,
  type CorpusBinaryMetrics,
  type CorpusGroundTruthEntry,
} from '../src/core/benchmark/corpus';

const args = process.argv.slice(2);
const targets: string[] = [];
let limit = 60;
let manifestPath: string | undefined;
let outMdPath: string | undefined;
let outJsonPath: string | undefined;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--limit' && args[i + 1]) { limit = Number(args[++i]) || 60; }
  else if (a === '--manifest' && args[i + 1]) { manifestPath = args[++i]; }
  else if (a === '--out' && args[i + 1]) { outMdPath = args[++i]; }
  else if (a === '--json' && args[i + 1]) { outJsonPath = args[++i]; }
  else if (!a.startsWith('--')) targets.push(a);
}

if (!targets.length) {
  console.error('Usage: npm run benchmark:corpus -- <exe-or-dir> [...] [--limit 60] [--manifest gt.json] [--out report.md] [--json report.json]');
  process.exit(1);
}

let groundTruth: CorpusGroundTruthEntry[] | undefined;
if (manifestPath && existsSync(manifestPath)) {
  groundTruth = JSON.parse(readFileSync(manifestPath, 'utf8')) as CorpusGroundTruthEntry[];
}

const files: string[] = [];
const EXTS = new Set(['.exe', '.dll', '.ocx']);
for (const t of targets) {
  const full = resolve(t);
  if (!existsSync(full)) { console.warn(`Skipping missing path: ${full}`); continue; }
  const st = statSync(full);
  if (st.isDirectory()) {
    for (const entry of readdirSync(full)) {
      const p = join(full, entry);
      if (statSync(p).isFile() && EXTS.has(extname(entry).toLowerCase())) files.push(p);
    }
  } else if (st.isFile()) {
    files.push(full);
  }
}

const results: CorpusBinaryMetrics[] = [];
for (const filePath of files) {
  const bytes = new Uint8Array(readFileSync(filePath));
  results.push(evaluateBinaryBytes(bytes, basename(filePath), filePath, { maxDecompileProcs: limit, groundTruth }));
}

const report = summarizeCorpus(results);
const md = formatCorpusMarkdown(report);
console.log(md);

if (outMdPath) writeFileSync(outMdPath, md, 'utf8');
if (outJsonPath) writeFileSync(outJsonPath, JSON.stringify(report, null, 2), 'utf8');

if (report.aggregate.groundTruthFailed > 0) {
  console.error(`Corpus ground-truth verification failed on ${report.aggregate.groundTruthFailed} binary(ies).`);
  process.exit(2);
}
