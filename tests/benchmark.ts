// CLI entrypoint for VBLens automated semantic benchmark:
//   npm run benchmark
import assert from 'node:assert/strict';
import { runSemanticBenchmark } from '../src/core/benchmark/runner';

const report = runSemanticBenchmark();
for (const c of report.cases) {
  console.log(`[${c.outcome.padEnd(11)}] (${c.category}) ${c.name}${c.detail ? ' — ' + c.detail : ''}`);
}
console.log('\nSummary:', JSON.stringify(report.metrics, null, 2));
assert.equal(report.metrics.failedCount, 0, 'Benchmark had failed ground-truth cases');
