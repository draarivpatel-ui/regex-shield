import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/regex-shield.mjs', import.meta.url));
const CASES = JSON.parse(readFileSync(new URL('./fixtures/cli-json.json', import.meta.url), 'utf8'));

const RISKS = ['safe', 'low', 'medium', 'high', 'critical'];
const PAYLOAD_KEYS = ['results', 'safe', 'threshold', 'tool', 'version'];
const RESULT_KEYS = [
  'complexity', 'findings', 'flags', 'index', 'pattern', 'risk', 'safe', 'score', 'witnessHint', 'witnesses'
];
const FINDING_KEYS = [
  'code', 'complexity', 'cwe', 'detail', 'explanation', 'id', 'index', 'message', 'remediation', 'rule',
  'severity', 'title'
];

const keys = (value) => Object.keys(value).sort();

for (const { name, args, exit, safe, results, parseErrors } of CASES) {
  test(`--json shape: ${name}`, () => {
    const run = spawnSync(process.execPath, [CLI, '--json', ...args], { encoding: 'utf8' });
    assert.equal(run.status, exit, run.stderr);
    assert.equal(run.stderr, '');
    const payload = JSON.parse(run.stdout);
    assert.deepEqual(keys(payload), parseErrors ? [...PAYLOAD_KEYS, 'parseErrors'].sort() : PAYLOAD_KEYS);
    assert.equal(payload.tool, 'regex-shield');
    assert.equal(payload.safe, safe);

    for (const result of payload.results) {
      assert.deepEqual(keys(result), RESULT_KEYS);
      assert.ok(RISKS.includes(result.risk));
      for (const finding of result.findings) {
        assert.deepEqual(keys(finding), FINDING_KEYS);
        assert.ok(RISKS.slice(1).includes(finding.severity));
        assert.equal(finding.cwe, 'CWE-1333');
      }
    }
    assert.deepEqual(
      payload.results.map(({ index, pattern, risk, findings }) => ({
        index, pattern, risk, findings: findings.map(({ code, severity }) => `${code} ${severity}`)
      })),
      results
    );

    for (const error of payload.parseErrors || []) {
      assert.deepEqual(keys(error), ['index', 'message', 'name']);
      assert.equal(error.name, 'RegexParseError');
      assert.ok(error.message.length > 0);
    }
    assert.deepEqual((payload.parseErrors || []).map((error) => error.index), parseErrors || []);
  });
}

test('--json prints no JSON for a usage error', () => {
  const run = spawnSync(process.execPath, [CLI, '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 2);
  assert.equal(run.stdout, '');
  assert.match(run.stderr, /no patterns supplied/);
});
