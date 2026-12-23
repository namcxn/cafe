// Builds and posts the plan/apply PR comment. Keeps a single comment per PR:
// the first one is updated in place on later runs.
const MARKER = '<!-- cafe-plan -->';
// Comments from before the marker existed: bot comments with this heading.
const LEGACY_HEADING = /^### Cafe (Plan|Apply):/;

// GitHub limits: PR comment 65536 chars, job summary 1 MiB.
const COMMENT_LIMIT = 60000;
const SUMMARY_LIMIT = 900000;

function truncate(out, limit, hint) {
  if (out.length <= limit) return out;
  return `${out.slice(0, limit)}\n... output truncated (${out.length - limit} more characters). ${hint}`;
}

function render({ out, applied, status }) {
  const title = applied === 'true' ? 'Apply' : 'Plan';
  return `### Cafe ${title}:\n<details><summary>Status: ${status}</summary>\n\n\`\`\`\n${out}\n\`\`\`\n</details>`;
}

function buildBody({ out, applied, status }) {
  const hint = 'See the job summary of the workflow run for the full output.';
  return `${MARKER}\n${render({ out: truncate(out, COMMENT_LIMIT, hint), applied, status })}`;
}

function buildSummary({ out, applied, status }) {
  return render({ out: truncate(out, SUMMARY_LIMIT, 'See the step log for the full output.'), applied, status });
}

function isCafeComment(c) {
  if (c.body.startsWith(MARKER)) return true;
  return c.user && c.user.type === 'Bot' && LEGACY_HEADING.test(c.body);
}

// Writes the same plan/apply report to the workflow run's job summary.
async function summarize({ core, env }) {
  const out = require('fs').readFileSync(env.CAFE_OUTPUT, 'utf8');
  await core.summary
    .addRaw(buildSummary({ out, applied: env.CAFE_APPLIED, status: env.CAFE_STATUS }), true)
    .write();
}

async function post({ github, context, env }) {
  const out = require('fs').readFileSync(env.CAFE_OUTPUT, 'utf8');
  const body = buildBody({ out, applied: env.CAFE_APPLIED, status: env.CAFE_STATUS });
  const { owner, repo } = context.repo;
  const issue_number = Number(env.CAFE_PR);

  const comments = await github.paginate(github.rest.issues.listComments, {
    owner,
    repo,
    issue_number,
    per_page: 100,
  });
  const existing = comments.find(isCafeComment);

  if (existing) {
    await github.rest.issues.updateComment({ owner, repo, comment_id: existing.id, body });
  } else {
    await github.rest.issues.createComment({ owner, repo, issue_number, body });
  }
}

module.exports = { MARKER, COMMENT_LIMIT, buildBody, buildSummary, summarize, post };
