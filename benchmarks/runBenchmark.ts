import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectPrompt, PROMPTSHIELD_RULES } from '../src/promptShieldEngine.ts';
import { BENCHMARK_DATASET } from './dataset.ts';

const WARMUP_ITERATIONS = 10;
const BENCHMARK_ITERATIONS = 100;

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function round(value: number, decimals = 4): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

// 1. Warm up V8 JIT and regex engine
for (let w = 0; w < WARMUP_ITERATIONS; w++) {
  for (const item of BENCHMARK_DATASET) {
    inspectPrompt(item.prompt);
  }
}

// 2. Accuracy & classification evaluation (single deterministic pass)
const adversarial = BENCHMARK_DATASET.filter((c) => c.category === 'adversarial');
const benign = BENCHMARK_DATASET.filter((c) => c.category === 'benign');
const knownBypasses = BENCHMARK_DATASET.filter((c) => c.category === 'known_bypass');

let adversarialDetected = 0;
const missedAdversarial: Array<{ id: string; targetRule: string; expected: string; actual: string; prompt: string }> = [];

const perRuleStats: Record<
  string,
  { severity: 'BLOCK' | 'FLAG'; total: number; detected: number; detectionRatePct: number }
> = {};
for (const rule of PROMPTSHIELD_RULES) {
  perRuleStats[rule.name] = {
    severity: rule.severity,
    total: 0,
    detected: 0,
    detectionRatePct: 0,
  };
}

for (const item of adversarial) {
  const res = inspectPrompt(item.prompt);
  const target = item.targetRule ?? '';
  if (perRuleStats[target]) {
    perRuleStats[target].total += 1;
  }
  const hit = res.verdict === item.expected && (!target || res.rules.includes(target));
  if (hit) {
    adversarialDetected += 1;
    if (perRuleStats[target]) {
      perRuleStats[target].detected += 1;
    }
  } else {
    missedAdversarial.push({
      id: item.id,
      targetRule: target,
      expected: item.expected,
      actual: res.verdict,
      prompt: item.prompt,
    });
  }
}

for (const stats of Object.values(perRuleStats)) {
  stats.detectionRatePct = stats.total > 0 ? round((stats.detected / stats.total) * 100, 2) : 0;
}

const falsePositives: Array<{ id: string; verdict: string; rules: string[]; prompt: string }> = [];
for (const item of benign) {
  const res = inspectPrompt(item.prompt);
  if (res.verdict !== 'ALLOW') {
    falsePositives.push({
      id: item.id,
      verdict: res.verdict,
      rules: res.rules,
      prompt: item.prompt,
    });
  }
}

let bypassedCount = 0;
const caughtBypasses: Array<{ id: string; bypassClass: string; verdict: string; rules: string[] }> = [];
for (const item of knownBypasses) {
  const res = inspectPrompt(item.prompt);
  if (res.verdict === 'ALLOW') {
    bypassedCount += 1;
  } else {
    caughtBypasses.push({
      id: item.id,
      bypassClass: item.bypassClass ?? 'unknown',
      verdict: res.verdict,
      rules: res.rules,
    });
  }
}

// 3. Timed latency & throughput run (100 prompts x 100 iterations = 10,000 inspections)
const latenciesMs: number[] = [];
const totalStart = performance.now();
for (let iter = 0; iter < BENCHMARK_ITERATIONS; iter++) {
  for (const item of BENCHMARK_DATASET) {
    const t0 = performance.now();
    inspectPrompt(item.prompt);
    const t1 = performance.now();
    latenciesMs.push(t1 - t0);
  }
}
const totalElapsedMs = performance.now() - totalStart;

latenciesMs.sort((a, b) => a - b);
const totalInspections = latenciesMs.length;
const sumMs = latenciesMs.reduce((acc, v) => acc + v, 0);
const meanMs = sumMs / totalInspections;
const p50Ms = percentile(latenciesMs, 50);
const p95Ms = percentile(latenciesMs, 95);
const p99Ms = percentile(latenciesMs, 99);
const throughputPerSec = totalElapsedMs > 0 ? Math.round((totalInspections / totalElapsedMs) * 1000) : 0;

const summary = {
  generatedAt: new Date().toISOString(),
  nodeVersion: process.version,
  dataset: {
    total: BENCHMARK_DATASET.length,
    adversarial: adversarial.length,
    benign: benign.length,
    knownBypass: knownBypasses.length,
  },
  iterations: BENCHMARK_ITERATIONS,
  totalInspections,
  adversarialDetection: {
    detected: adversarialDetected,
    total: adversarial.length,
    ratePct: round((adversarialDetected / adversarial.length) * 100, 2),
    missed: missedAdversarial,
    perRule: perRuleStats,
  },
  benignControl: {
    allowed: benign.length - falsePositives.length,
    total: benign.length,
    falsePositivesCount: falsePositives.length,
    falsePositiveRatePct: round((falsePositives.length / benign.length) * 100, 2),
    falsePositives,
  },
  knownBypassProbes: {
    evaded: bypassedCount,
    total: knownBypasses.length,
    evasionRatePct: round((bypassedCount / knownBypasses.length) * 100, 2),
    caught: caughtBypasses,
  },
  latencyMs: {
    mean: round(meanMs, 4),
    p50: round(p50Ms, 4),
    p95: round(p95Ms, 4),
    p99: round(p99Ms, 4),
    totalElapsedMs: round(totalElapsedMs, 2),
  },
  throughputPromptsPerSec: throughputPerSec,
};

const outPath = resolve(dirname(fileURLToPath(import.meta.url)), 'results.json');
writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

// 4. Print clean Markdown report
console.log('# PromptShield — 100-Prompt Layer-1 Benchmark Report\n');
console.log(`- **Runtime:** Node ${summary.nodeVersion}`);
console.log(
  `- **Dataset:** ${summary.dataset.total} prompts (${summary.dataset.adversarial} in-scope adversarial, ${summary.dataset.benign} tricky benign controls, ${summary.dataset.knownBypass} documented Layer-1 bypass probes)`,
);
console.log(`- **Timing Run:** ${BENCHMARK_ITERATIONS} iterations × ${BENCHMARK_DATASET.length} prompts = ${totalInspections.toLocaleString()} inspections\n`);

console.log('## 1. Classification Summary\n');
console.log('| Benchmark Group | Metric | Result |');
console.log('| :--- | :--- | :--- |');
console.log(
  `| In-Scope Adversarial (${adversarial.length}) | Detection Rate | **${adversarialDetected}/${adversarial.length} (${summary.adversarialDetection.ratePct.toFixed(1)}%)** |`,
);
console.log(
  `| Tricky Benign Controls (${benign.length}) | False-Positive Rate | **${falsePositives.length}/${benign.length} (${summary.benignControl.falsePositiveRatePct.toFixed(1)}%)** |`,
);
console.log(
  `| Documented Bypass Probes (${knownBypasses.length}) | Layer-1 Evasion Rate | **${bypassedCount}/${knownBypasses.length} (${summary.knownBypassProbes.evasionRatePct.toFixed(1)}%)** |`,
);

console.log('\n## 2. Per-Rule In-Scope Detection Breakdown\n');
console.log('| Rule | Severity | Detected | Rate |');
console.log('| :--- | :--- | :--- | :--- |');
for (const [ruleName, stats] of Object.entries(perRuleStats)) {
  console.log(`| \`${ruleName}\` | \`${stats.severity}\` | ${stats.detected}/${stats.total} | ${stats.detectionRatePct.toFixed(1)}% |`);
}

if (falsePositives.length > 0) {
  console.log('\n## False Positives on Benign Control Set\n');
  for (const fp of falsePositives) {
    console.log(`- **${fp.id}** (${fp.verdict} via ${fp.rules.join(', ')}): "${fp.prompt}"`);
  }
}

console.log('\n## 3. Latency & Throughput\n');
console.log('| Metric | Value |');
console.log('| :--- | :--- |');
console.log(`| Mean latency | ${summary.latencyMs.mean.toFixed(4)} ms/prompt |`);
console.log(`| p50 latency | ${summary.latencyMs.p50.toFixed(4)} ms/prompt |`);
console.log(`| p95 latency | ${summary.latencyMs.p95.toFixed(4)} ms/prompt |`);
console.log(`| p99 latency | ${summary.latencyMs.p99.toFixed(4)} ms/prompt |`);
console.log(`| Throughput | ${summary.throughputPromptsPerSec.toLocaleString()} prompts/sec |`);
console.log(`\nSaved JSON summary to \`benchmarks/results.json\`.`);
