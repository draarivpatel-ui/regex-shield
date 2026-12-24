import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { analyzeRegex, assertSafeRegex, isSafeRegex, UnsafeRegexError } from '../src/index.mjs';

const CLI = fileURLToPath(new URL('../bin/regex-shield.mjs', import.meta.url));

// One pattern for each risk level, lowest first.
const LEVELS = [
  ['safe', '^a$'],
  ['low', '.+'],
  ['medium', '(a?){20}'],
  ['high', '.*.*$'],
  ['critical', '(a+)+$']
];

test('the fixtures cover every risk level', () => {
  for (const [risk, pattern] of LEVELS) assert.equal(analyzeRegex(pattern).risk, risk);
});

// A threshold is inclusive: a pattern passes one step below it and fails at it and above it.
for (const [limit, [threshold]] of LEVELS.entries()) {
  for (const [level, [risk, pattern]] of LEVELS.entries()) {
    const passes = level < limit;
    test(`${risk} risk ${passes ? 'passes' : 'fails'} the ${threshold} threshold`, () => {
      assert.equal(isSafeRegex(pattern, { threshold }), passes);
      if (passes) assert.equal(assertSafeRegex(pattern, { threshold }).risk, risk);
      else assert.throws(() => assertSafeRegex(pattern, { threshold }), UnsafeRegexError);

      const cli = spawnSync(process.execPath, [CLI, '--threshold', threshold, pattern], { encoding: 'utf8' });
      assert.equal(cli.status, passes ? 0 : 1, cli.stderr);
    });
  }
}

test('the default threshold is medium in the library and the CLI', () => {
  for (const [risk, pattern] of LEVELS) {
    const passes = risk === 'safe' || risk === 'low';
    assert.equal(isSafeRegex(pattern), passes, risk);
    assert.equal(spawnSync(process.execPath, [CLI, pattern]).status, passes ? 0 : 1, risk);
  }
});
