const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { buildBody, post } = require('../../scripts/comment.js');

test('plan body', () => {
  const body = buildBody({ out: 'ZONE TYPE', applied: 'false', status: 'OK' });
  assert.equal(
    body,
    '### Cafe Plan:\n<details><summary>Status: OK</summary>\n\n```\nZONE TYPE\n```\n</details>',
  );
});

test('apply body and failed status', () => {
  const body = buildBody({ out: 'x', applied: 'true', status: 'FAILED' });
  assert.match(body, /^### Cafe Apply:/);
  assert.match(body, /Status: FAILED/);
});

test('post reads output file and comments on the right PR', async () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cafe-')), 'out.txt');
  fs.writeFileSync(file, 'deleting a.example.com');
  const calls = [];
  const github = { rest: { issues: { createComment: async (a) => calls.push(a) } } };
  await post({
    github,
    context: { repo: { owner: 'o', repo: 'r' } },
    env: { CAFE_OUTPUT: file, CAFE_APPLIED: 'false', CAFE_STATUS: 'OK', CAFE_PR: '12' },
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].issue_number, 12);
  assert.equal(calls[0].owner, 'o');
  assert.equal(calls[0].repo, 'r');
  assert.match(calls[0].body, /deleting a\.example\.com/);
});
