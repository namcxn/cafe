const test = require('node:test');
const assert = require('node:assert/strict');
const gate = require('../../scripts/gate.js');

function run(eventName, payload) {
  const outputs = {};
  const warnings = [];
  const core = {
    setOutput: (k, v) => { outputs[k] = v; },
    warning: (m) => warnings.push(m),
  };
  gate({ context: { eventName, payload }, core });
  return { outputs, warnings };
}

const comment = (body, assoc = 'MEMBER', extra = {}) => ({
  action: 'created',
  issue: { number: 7, pull_request: {} },
  comment: { body, author_association: assoc, user: { login: 'bob' } },
  ...extra,
});

test('pull_request runs and targets the PR', () => {
  const { outputs } = run('pull_request', { pull_request: { number: 42 } });
  assert.deepEqual(outputs, { run: 'true', pr: '42' });
});

test('push runs with no PR', () => {
  const { outputs } = run('push', {});
  assert.equal(outputs.run, 'true');
  assert.equal(outputs.pr, undefined);
});

for (const body of ['/cafe plan', '  /cafe plan', '/cafe   plan please', '/cafe plan\nmore']) {
  test(`comment ${JSON.stringify(body)} triggers`, () => {
    const { outputs } = run('issue_comment', comment(body));
    assert.deepEqual(outputs, { run: 'true', pr: '7' });
  });
}

for (const body of ['looks good', 'please /cafe plan', '/cafe planning', '/cafe apply', '/cafeplan']) {
  test(`comment ${JSON.stringify(body)} is ignored`, () => {
    assert.equal(run('issue_comment', comment(body)).outputs.run, 'false');
  });
}

for (const assoc of ['OWNER', 'MEMBER', 'COLLABORATOR']) {
  test(`${assoc} is trusted`, () => {
    assert.equal(run('issue_comment', comment('/cafe plan', assoc)).outputs.run, 'true');
  });
}

for (const assoc of ['NONE', 'CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR']) {
  test(`${assoc} is rejected with a warning`, () => {
    const { outputs, warnings } = run('issue_comment', comment('/cafe plan', assoc));
    assert.equal(outputs.run, 'false');
    assert.equal(outputs.pr, undefined);
    assert.match(warnings[0], new RegExp(`bob.*${assoc}`));
  });
}

test('comment on a plain issue (not a PR) is ignored', () => {
  const p = comment('/cafe plan');
  delete p.issue.pull_request;
  assert.equal(run('issue_comment', p).outputs.run, 'false');
});

test('edited/deleted comments are ignored', () => {
  for (const action of ['edited', 'deleted']) {
    assert.equal(run('issue_comment', comment('/cafe plan', 'OWNER', { action })).outputs.run, 'false');
  }
});
