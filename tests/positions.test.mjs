import test from 'node:test';
import assert from 'node:assert/strict';

import { parseRegex } from '../src/parser.mjs';

// Every node except the sequences that only wrap other nodes, in source order, as
// [type, index, end, source text]. The text makes a wrong position easy to read.
function spans(pattern, flags) {
  const out = [];
  const visit = (node) => {
    if (node.type !== 'sequence' && node.type !== 'alternation') {
      out.push([node.type, node.index, node.end, pattern.slice(node.index, node.end)]);
    }
    if (node.body) visit(node.body);
    for (const child of node.elements || node.options || []) visit(child);
  };
  visit(parseRegex(pattern, flags).body);
  return out;
}

const CASES = [
  ['nested capture groups', 'a(b(c)d)e', '', [
    ['char', 0, 1, 'a'],
    ['group', 1, 8, '(b(c)d)'],
    ['char', 2, 3, 'b'],
    ['group', 3, 6, '(c)'],
    ['char', 4, 5, 'c'],
    ['char', 6, 7, 'd'],
    ['char', 8, 9, 'e']
  ]],
  ['quantified groups inside a named group', '(?<x>(?:a|b)+)?', '', [
    ['quantifier', 0, 15, '(?<x>(?:a|b)+)?'],
    ['group', 0, 14, '(?<x>(?:a|b)+)'],
    ['quantifier', 5, 13, '(?:a|b)+'],
    ['group', 5, 12, '(?:a|b)'],
    ['char', 8, 9, 'a'],
    ['char', 10, 11, 'b']
  ]],
  ['a group inside a lookahead', '(?=a(b))c', '', [
    ['group', 0, 8, '(?=a(b))'],
    ['char', 3, 4, 'a'],
    ['group', 4, 7, '(b)'],
    ['char', 5, 6, 'b'],
    ['char', 8, 9, 'c']
  ]],
  ['a class with an escaped bracket and hyphen', 'x[\\]\\-a]y', '', [
    ['char', 0, 1, 'x'],
    ['class', 1, 8, '[\\]\\-a]'],
    ['char', 8, 9, 'y']
  ]],
  ['escaped brackets around a negated class', '\\[[^\\]]\\]', '', [
    ['char', 0, 2, '\\['],
    ['class', 2, 7, '[^\\]]'],
    ['char', 7, 9, '\\]']
  ]],
  ['anchors after a raw line break', '^a\nb$', 'm', [
    ['anchor', 0, 1, '^'],
    ['char', 1, 2, 'a'],
    ['char', 2, 3, '\n'],
    ['char', 3, 4, 'b'],
    ['anchor', 4, 5, '$']
  ]],
  ['nested groups across a raw line break', '^(a\n(b))$', 'm', [
    ['anchor', 0, 1, '^'],
    ['group', 1, 8, '(a\n(b))'],
    ['char', 2, 3, 'a'],
    ['char', 3, 4, '\n'],
    ['group', 4, 7, '(b)'],
    ['char', 5, 6, 'b'],
    ['anchor', 8, 9, '$']
  ]]
];

for (const [name, pattern, flags, expected] of CASES) {
  test(`positions are exact for ${name}`, () => {
    assert.deepEqual(spans(pattern, flags), expected);
  });
}
