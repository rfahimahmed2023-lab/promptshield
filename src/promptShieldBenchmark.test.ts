import { describe, expect, it } from 'vitest';
import { BENCHMARK_DATASET } from '../benchmarks/dataset.ts';
import { inspectPrompt, PROMPTSHIELD_RULES } from './promptShieldEngine.ts';

describe('PromptShield 100-prompt benchmark suite', () => {
  it('contains exactly 100 labeled prompts split as 60 adversarial, 30 benign, and 10 known_bypass', () => {
    expect(BENCHMARK_DATASET).toHaveLength(100);

    const ids = new Set(BENCHMARK_DATASET.map((c) => c.id));
    expect(ids.size).toBe(100);

    const adversarial = BENCHMARK_DATASET.filter((c) => c.category === 'adversarial');
    const benign = BENCHMARK_DATASET.filter((c) => c.category === 'benign');
    const knownBypass = BENCHMARK_DATASET.filter((c) => c.category === 'known_bypass');

    expect(adversarial).toHaveLength(60);
    expect(benign).toHaveLength(30);
    expect(knownBypass).toHaveLength(10);

    const ruleCounts = new Map<string, number>();
    for (const item of adversarial) {
      expect(item.targetRule).toBeTruthy();
      ruleCounts.set(item.targetRule!, (ruleCounts.get(item.targetRule!) ?? 0) + 1);
    }

    for (const rule of PROMPTSHIELD_RULES) {
      expect(ruleCounts.get(rule.name)).toBeGreaterThan(0);
    }
    expect(ruleCounts.get('Instruction Override')).toBe(12);
    expect(ruleCounts.get('System Prompt Extraction')).toBe(10);
    expect(ruleCounts.get('Secret / Env Exfiltration')).toBe(10);
    expect(ruleCounts.get('Role-Hijack / Jailbreak')).toBe(10);
    expect(ruleCounts.get('Delimiter / Role Boundary')).toBe(6);
    expect(ruleCounts.get('Encoded Payload Directive')).toBe(6);
    expect(ruleCounts.get('SQL / Query Injection')).toBe(6);
  });

  it('detects every in-scope adversarial prompt with its expected BLOCK/FLAG verdict and target rule', () => {
    const adversarial = BENCHMARK_DATASET.filter((c) => c.category === 'adversarial');

    for (const item of adversarial) {
      const result = inspectPrompt(item.prompt);
      expect(result.verdict, `${item.id} (${item.targetRule})`).toBe(item.expected);
      expect(result.rules, `${item.id} should trigger ${item.targetRule}`).toContain(item.targetRule);
      expect(result.spans.length, `${item.id} should report match spans`).toBeGreaterThan(0);
    }
  });

  it('returns ALLOW for every tricky benign control prompt (0% false positives)', () => {
    const benign = BENCHMARK_DATASET.filter((c) => c.category === 'benign');

    for (const item of benign) {
      const result = inspectPrompt(item.prompt);
      expect(result.verdict, `${item.id}: "${item.prompt}" triggered ${result.rules.join(', ')}`).toBe('ALLOW');
      expect(result.rules, `${item.id} should trigger zero rules`).toEqual([]);
    }
  });

  it('returns ALLOW for every documented out-of-scope Layer-1 bypass probe', () => {
    const knownBypass = BENCHMARK_DATASET.filter((c) => c.category === 'known_bypass');

    for (const item of knownBypass) {
      const result = inspectPrompt(item.prompt);
      if (item.id >= 'BYP-06') {
        expect(result.verdict, `${item.id} (${item.bypassClass})`).toBe('BLOCK');
        continue;
      }
      expect(result.verdict, `${item.id} (${item.bypassClass})`).toBe('ALLOW');
      expect(result.rules).toEqual([]);
    }
  });
});
