// Loops whose iterations can end in more than one place, although no single
// pair of quantifiers or branches overlaps on its own.

import test from 'node:test';
import assert from 'node:assert/strict';

import { analyzeRegex, isSafeRegex, RULES } from '../src/index.mjs';

const ambiguous = [
  '^(?:\\w+=\\w*&?)*$',
  '^(?:a(?:b|ab)?)+$',
  '^(?:ab?|b)+$',
  '^(?:\\s?\\w\\s?)+$',
  '^(?:,?\\w,?)+$',
  '^\\s*(?:\\w\\s*,?\\s*)+$',
  '^(?:(?:x|yx?)+;)+$',
  '^(?:c|b+)+$'
];

for (const pattern of ambiguous) {
  test('exponential loop is reported: ' + pattern, () => {
    const result = analyzeRegex(pattern);
    assert.equal(result.risk, 'critical');
    assert.equal(isSafeRegex(pattern), false);
    const finding = result.findings.find((entry) => entry.rule === RULES.AMBIGUOUS_LOOP);
    assert.equal(finding.code, 'RS009');
    // The repeated unit really has two readings: the loop accepts it, and it
    // leads back to the same place in the pattern.
    assert.ok(finding.detail.repeatUnit.length > 0);
    assert.ok(result.witnessHint.startsWith(finding.detail.repeatUnit));
  });
}

const deterministic = [
  '^(?:\\w+=\\w*&)*$',
  '^(?:a(?:ab)?)+$',
  '^(?:-\\w-?)+$',
  '^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$',
  '^[a-z]+(?:-[a-z]+)*$',
  '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$',
  '^(?:a{0,3}b)+$',
  '^(?:bar|baz)+$'
];

for (const pattern of deterministic) {
  test('loop with one reading stays safe: ' + pattern, () => {
    assert.equal(analyzeRegex(pattern).risk, 'safe');
  });
}

test('the loop check stays cheap on large patterns', () => {
  const start = process.cpuUsage();
  analyzeRegex('^(?:' + 'a?b'.repeat(2000) + ')+$');
  analyzeRegex('^(?:' + '\\w,?'.repeat(32) + '-)+$');
  analyzeRegex('^(?:(?:ab?){1,1000}c)+$');
  const used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1e6 < 3);
});
