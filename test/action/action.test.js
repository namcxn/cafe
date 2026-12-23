// Structural checks on action.yml: wiring between steps, scripts and outputs.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const text = fs.readFileSync(path.resolve(__dirname, '../../action.yml'), 'utf8');

test('every script referenced by action.yml exists', () => {
  const refs = [...text.matchAll(/scripts\/([\w.-]+)/g)].map((m) => m[1]);
  assert.ok(refs.length >= 4);
  for (const f of new Set(refs)) {
    assert.ok(fs.existsSync(path.resolve(__dirname, '../../scripts', f)), `missing scripts/${f}`);
  }
});

test('outputs map to the run step', () => {
  assert.match(text, /value: \$\{\{ steps\.run\.outputs\.status \}\}/);
  assert.match(text, /value: \$\{\{ steps\.run\.outputs\.applied \}\}/);
});

test('steps after the gate are all conditional on it (except the failure step)', () => {
  const steps = text.split(/\n {4}- name: /).slice(2);
  assert.ok(steps.length >= 4);
  for (const s of steps) {
    const name = s.split('\n')[0];
    if (name === 'Fail if cafe failed') continue;
    assert.match(s, /if: steps\.gate\.outputs\.run == 'true'/, `${name} is not gated`);
  }
});
