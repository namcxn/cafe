const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { MARKER, COMMENT_LIMIT, buildBody, buildSummary, summarize, post } = require('../../scripts/comment.js');

test('plan body starts with the marker', () => {
  const body = buildBody({ out: 'ZONE TYPE', applied: 'false', status: 'OK' });
  assert.equal(
    body,
    `${MARKER}\n### Cafe Plan:\n<details><summary>Status: OK</summary>\n\n\`\`\`\nZONE TYPE\n\`\`\`\n</details>`,
  );
});

test('apply body and failed status', () => {
  const body = buildBody({ out: 'x', applied: 'true', status: 'FAILED' });
  assert.match(body, /### Cafe Apply:/);
  assert.match(body, /Status: FAILED/);
});

function setup(existing) {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cafe-')), 'out.txt');
  fs.writeFileSync(file, 'deleting a.example.com');
  const calls = { list: [], create: [], update: [] };
  const github = {
    paginate: async (fn, args) => {
      assert.equal(fn, github.rest.issues.listComments);
      calls.list.push(args);
      return existing;
    },
    rest: {
      issues: {
        listComments: () => {},
        createComment: async (a) => calls.create.push(a),
        updateComment: async (a) => calls.update.push(a),
      },
    },
  };
  const run = () =>
    post({
      github,
      context: { repo: { owner: 'o', repo: 'r' } },
      env: { CAFE_OUTPUT: file, CAFE_APPLIED: 'false', CAFE_STATUS: 'OK', CAFE_PR: '12' },
    });
  return { calls, run };
}

const human = (id, body) => ({ id, body, user: { type: 'User' } });
const bot = (id, body) => ({ id, body, user: { type: 'Bot' } });

test('creates a comment when none exists', async () => {
  const { calls, run } = setup([human(1, 'lgtm')]);
  await run();
  assert.equal(calls.update.length, 0);
  assert.equal(calls.create.length, 1);
  assert.equal(calls.create[0].issue_number, 12);
  assert.equal(calls.create[0].owner, 'o');
  assert.equal(calls.create[0].repo, 'r');
  assert.match(calls.create[0].body, /deleting a\.example\.com/);
  assert.equal(calls.list[0].issue_number, 12);
});

test('updates the first cafe comment instead of creating another', async () => {
  const { calls, run } = setup([
    human(1, 'lgtm'),
    bot(2, `${MARKER}\n### Cafe Plan:\nold`),
    bot(3, `${MARKER}\n### Cafe Plan:\nnewer duplicate`),
  ]);
  await run();
  assert.equal(calls.create.length, 0);
  assert.equal(calls.update.length, 1);
  assert.equal(calls.update[0].comment_id, 2);
  assert.match(calls.update[0].body, /deleting a\.example\.com/);
});

test('adopts a legacy bot comment without the marker', async () => {
  const { calls, run } = setup([bot(5, '### Cafe Plan:\n<details>old</details>')]);
  await run();
  assert.equal(calls.create.length, 0);
  assert.equal(calls.update[0].comment_id, 5);
});

test('does not hijack a human comment that merely looks like cafe output', async () => {
  const { calls, run } = setup([human(6, '### Cafe Plan:\nquoted by a person')]);
  await run();
  assert.equal(calls.update.length, 0);
  assert.equal(calls.create.length, 1);
});

test('summary has the same report but no marker', () => {
  const s = buildSummary({ out: 'ZONE', applied: 'true', status: 'OK' });
  assert.equal(s, '### Cafe Apply:\n<details><summary>Status: OK</summary>\n\n```\nZONE\n```\n</details>');
  assert.ok(!s.includes(MARKER));
});

test('comment output is truncated below the 65536 char GitHub limit', () => {
  const body = buildBody({ out: 'x'.repeat(200000), applied: 'false', status: 'OK' });
  assert.ok(body.length < 65536, `body is ${body.length} chars`);
  assert.match(body, /output truncated/);
  assert.match(body, /job summary/);
  assert.ok(buildBody({ out: 'x'.repeat(COMMENT_LIMIT), applied: 'false', status: 'OK' }).indexOf('truncated') === -1);
});

test('summarize writes the report to the job summary', async () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cafe-')), 'out.txt');
  fs.writeFileSync(file, 'creating a.example.com');
  const raw = [];
  let written = false;
  const core = {
    summary: {
      addRaw(text, eol) { raw.push([text, eol]); return this; },
      async write() { written = true; },
    },
  };
  await summarize({ core, env: { CAFE_OUTPUT: file, CAFE_APPLIED: 'true', CAFE_STATUS: 'FAILED' } });
  assert.ok(written);
  assert.match(raw[0][0], /### Cafe Apply:/);
  assert.match(raw[0][0], /Status: FAILED/);
  assert.match(raw[0][0], /creating a\.example\.com/);
});
