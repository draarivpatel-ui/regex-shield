import { RegexParseError, UnsafeRegexError, analyzeRegex } from '@aarivbuildz/regex-shield';

const parseError = new RegexParseError('Unexpected token', ')', 0);
const unsafe = new UnsafeRegexError(analyzeRegex('a'));
// @ts-expect-error A message alone is not an analysis.
new UnsafeRegexError('unsafe');
