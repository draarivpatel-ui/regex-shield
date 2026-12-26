import shield = require('@aarivbuildz/regex-shield');

const parseError = new shield.RegexParseError('Unexpected token', ')', 0);
const unsafe = new shield.UnsafeRegexError(shield.analyzeRegex('a'));
// @ts-expect-error The source index must be numeric.
new shield.RegexParseError('Unexpected token', ')', '0');
