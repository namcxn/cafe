const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { runScript } = require('./helpers.js');

// Fake cafe records its args and CAFE_CONFIRM, prints a line, exits with $FAKE_RC.
const cafe = 'echo "args=$* confirm=$CAFE_CONFIRM"; exit ${FAKE_RC:-0}';
const base = { TOKEN_SOURCE: 'env', EVENT_NAME: 'pull_request', CONFIRM: 'auto' };

const run = (env) => runScript('run.sh', { env: { ...base, ...env }, stubs: { cafe } });

test('auto + pull_request plans only', () => {
  const r = run({});
  assert.equal(r.status, 0);
  assert.equal(r.githubOutput.status, 'OK');
  assert.equal(r.githubOutput.applied, 'false');
  assert.match(r.stdout, /confirm=no/);
});

test('auto + push applies', () => {
  const r = run({ EVENT_NAME: 'push' });
  assert.equal(r.githubOutput.applied, 'true');
  assert.match(r.stdout, /confirm=yes/);
});

test('auto + issue_comment plans only', () => {
  assert.equal(run({ EVENT_NAME: 'issue_comment' }).githubOutput.applied, 'false');
});

test('explicit yes/no override the event', () => {
  assert.equal(run({ CONFIRM: 'yes' }).githubOutput.applied, 'true');
  assert.equal(run({ CONFIRM: 'no', EVENT_NAME: 'push' }).githubOutput.applied, 'false');
});

test('token source is passed as -token flag', () => {
  assert.match(run({ TOKEN_SOURCE: 'vault' }).stdout, /args=-token=vault/);
});

test('cafe failure is reported via status, step itself exits 0', () => {
  const r = run({ FAKE_RC: '3' });
  assert.equal(r.status, 0);
  assert.equal(r.githubOutput.status, 'FAILED');
});

test('output file contains cafe output and path is published', () => {
  const r = run({});
  assert.match(fs.readFileSync(r.githubOutput.output, 'utf8'), /args=-token=env/);
});
