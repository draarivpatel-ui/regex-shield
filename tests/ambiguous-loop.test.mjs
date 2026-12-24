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

// An unbounded quantifier with a minimum above one is the same loop as plus:
// x{2,} is xx*, and the starred part reads exactly like the loop in x+.
// Building min copies of the body used to push large bodies over the position
// cap and skip the check silently.
const minVariants = [];
for (const pattern of ambiguous) {
  for (const min of [2, 3]) {
    if (pattern.endsWith('*$') || pattern.endsWith('+$')) {
      minVariants.push(pattern.slice(0, -2) + '{' + min + ',}$');
    }
  }
}

for (const pattern of minVariants) {
  test('unbounded minimum above one is still checked: ' + pattern, () => {
    const result = analyzeRegex(pattern);
    assert.equal(result.risk, 'critical');
    assert.equal(isSafeRegex(pattern), false);
    const finding = result.findings.find((entry) => entry.rule === RULES.AMBIGUOUS_LOOP);
    assert.ok(finding, 'expected RS009 for ' + pattern);
    assert.equal(finding.code, 'RS009');
  });
}

test('domain label loops with a minimum above one are critical', () => {
  for (const min of [2, 3]) {
    const pattern = '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)' + '{' + min + ',}$';
    const result = analyzeRegex(pattern);
    assert.equal(result.risk, 'critical');
    assert.ok(result.findings.some((entry) => entry.code === 'RS009'), pattern);
  }
});

test('large loop bodies with a minimum above one are not skipped', () => {
  // Each body fits the position cap once but not min times, which is what used
  // to push the check over the cap and silently skip it.
  const patterns = [
    '^(?:\\w+=\\w*&?' + 'c?'.repeat(58) + '){3,}$',
    '^(?:ab?|b' + 'c?'.repeat(61) + '){2,}$'
  ];
  for (const pattern of patterns) {
    const result = analyzeRegex(pattern);
    assert.equal(result.risk, 'critical', pattern);
    assert.ok(result.findings.some((entry) => entry.code === 'RS009'), pattern);
  }
});

// A loop the exact check cannot run on must not look verified. RS010 says
// plainly that the loop was not checked, and the predicates refuse it.
test('a loop too large to analyse is reported as not checked', () => {
  const pattern = '^(?:a(?:a)?' + 'c?'.repeat(63) + ')+$';
  const result = analyzeRegex(pattern);
  const finding = result.findings.find((entry) => entry.rule === RULES.UNCHECKED_LOOP);
  assert.ok(finding, 'expected RS010');
  assert.equal(finding.code, 'RS010');
  assert.equal(finding.severity, 'medium');
  assert.equal(result.safe, false);
  assert.equal(result.complexity.worstCase, 'unknown');
});

test('a second reading that an anchor or lookaround may rule out is refused', () => {
  const patterns = [
    '^(?:aa?(?=a))+$', '^(?:a(?:a)?(?=a?))+$', '^(?:(?:(?=x)|(?=.))x)+$', '^(?:(?:(?=x))?x)+$',
    '^(?:(?:\\b|(?!b))a)+$', '^(?:(?:a|(?!b)a)c)+$'
  ];
  for (const pattern of patterns) {
    const result = analyzeRegex(pattern);
    const finding = result.findings.find((entry) => entry.code === 'RS010');
    assert.ok(finding, 'expected RS010 for ' + pattern);
    assert.equal(finding.severity, 'medium');
    assert.equal(result.safe, false);
    assert.equal(result.complexity.worstCase, 'unknown');
  }
});

test('anchors and lookarounds in a loop with one reading per text are safe', () => {
  const patterns = [
    '^(?:(?!foo).)*$', '^(?:a^b)+$', '(?:\\bfoo\\b\\s*)+$', '(?:[a-z](?=[A-Z])|[A-Z])+',
    '^(?!-)(?:[a-zA-Z0-9-]{1,63}(?<!-)\\.)+[a-zA-Z]{2,63}$', '^(?:\\d(?:,|$))+$'
  ];
  for (const pattern of patterns) {
    const result = analyzeRegex(pattern);
    assert.deepEqual(result.findings.map((entry) => entry.code), [], pattern);
    assert.equal(result.safe, true);
  }
});

test('an unchecked loop does not hide a known exponential one', () => {
  assert.equal(analyzeRegex('^(?:aa?(?=a))+(?:b+)+$').complexity.worstCase, 'exponential');
});

test('a loop holding a backreference keeps its shape finding and says it is not checked', () => {
  const result = analyzeRegex('^(?:(a){2}\\1?)+$');
  assert.ok(result.findings.some((entry) => entry.code === 'RS004'));
  assert.ok(result.findings.some((entry) => entry.code === 'RS010'));
});

// The loop check has a global work budget per pattern, so a pattern with very
// many loops cannot occupy the analyzer itself. When the budget runs out the
// result says so instead of looking clean.
test('many dense loops stay inside the work budget and say when it runs out', () => {
  const body = 'a' + '[a-z]?'.repeat(63);
  const pattern = '^' + ('(?:' + body + ')+').repeat(128) + '$';
  assert.equal(pattern.length, 49154);
  // The best of three runs, so a busy machine does not fail the test. It took 4 seconds without the budget.
  let result;
  let cpuSeconds = Infinity;
  for (let run = 0; run < 3; run += 1) {
    const start = process.cpuUsage();
    result = analyzeRegex(pattern, { witnesses: false });
    const used = process.cpuUsage(start);
    cpuSeconds = Math.min(cpuSeconds, (used.user + used.system) / 1e6);
  }
  assert.ok(cpuSeconds < 1.5, 'cpu seconds: ' + cpuSeconds);
  assert.equal(result.risk, 'critical');
  assert.ok(result.findings.some((entry) => entry.code === 'RS009'));
  const budget = result.findings.find((entry) => entry.code === 'RS010');
  assert.ok(budget, 'expected the budget finding');
  assert.equal(budget.severity, 'medium');
});

test('a single maximum size loop is still checked exactly', () => {
  const body = 'a' + '[a-z]?'.repeat(63);
  const result = analyzeRegex('^(?:' + body + ')+$', { witnesses: false });
  assert.ok(result.findings.some((entry) => entry.code === 'RS009'));
  assert.ok(!result.findings.some((entry) => entry.code === 'RS010'));
});

// Inside a larger loop the minimum count decides how a text is read: a run of
// one or two letters is the first part, a longer run the second.
test('a nested minimum count is kept exactly', () => {
  const safe = analyzeRegex('^(?:c{2,}a{1,2}(?:c{1,2}[ab]{3,})*)*$', { witnesses: false });
  assert.ok(!safe.findings.some((entry) => entry.code === 'RS009'));
  const unsafe = analyzeRegex('^(?:c{2,}a{1,3}(?:c{1,2}[ab]{3,})*)*$', { witnesses: false });
  assert.ok(unsafe.findings.some((entry) => entry.code === 'RS009'));
});

test('a loop that passes nothing in two ways is refused behind an exact {1} as well', () => {
  const checks = ['(?=a)', '(?<=c)', '(?!c)', '\\B'];
  const pairs = checks.flatMap((check) => [
    [`(?:${check}){1}`, `(?:${check}){1}`],
    [`(?:${check}){1}?`, check],
    [`(?:(?:${check}){1}){1}`, '']
  ]);
  for (const [left, right] of pairs) {
    const source = `^(?:(?:${left}|${right})a)+!$`;
    const result = analyzeRegex(source);
    assert.equal(result.safe, false, source);
    assert.deepEqual(result.findings.map((finding) => finding.code), ['RS010'], source);
    assert.equal(isSafeRegex(source), false, source);
  }
  assert.equal(isSafeRegex('^(?:(?:(?=a)){1}a)+!$'), true);
  assert.equal(isSafeRegex('^(?:(?:(?=a)a){1}|b)+!$'), true);
});

test('a loop that reads nothing in two ways is refused', () => {
  const parts = ['(?:|)', '(|)', '(|())', '(?:(?:|)){1}', '(?:|){1}', '(?:|){2}', '(?:b*|c*)', '(?:b?|)', '(?:|)(?:|)', '(?:(?:|)b?)'];
  for (const part of parts) {
    for (const body of [`${part}a`, `a${part}`, `(?:${part}a|d)`, `(?:a${part}){1,2}d`, `a(?:${part}a)?`]) {
      const source = `^(?:${body})+!$`;
      assert.equal(analyzeRegex(source).risk, 'critical', source);
    }
  }
});

test('a part with one way to read nothing stays accepted', () => {
  for (const source of ['^(?:(?:)a)+!$', '^(?:(?:|b)a)+!$', '^(?:a(?:b*|c))+!$', '^(?:(?:b{0,2})a)+!$', '^(?:(?:(?:|b){1}){1}a)+!$']) {
    assert.equal(isSafeRegex(source), true, source);
  }
});

test('many parts that read nothing in two ways are analyzed quickly', () => {
  const start = performance.now();
  assert.equal(isSafeRegex(`^(?:a${'(?:|)'.repeat(2000)}b)+!$`), false);
  assert.ok(performance.now() - start < 2000);
});
