// Builds and posts the plan/apply PR comment.
function buildBody({ out, applied, status }) {
  const title = applied === 'true' ? 'Apply' : 'Plan';
  return `### Cafe ${title}:\n<details><summary>Status: ${status}</summary>\n\n\`\`\`\n${out}\n\`\`\`\n</details>`;
}

async function post({ github, context, env }) {
  const out = require('fs').readFileSync(env.CAFE_OUTPUT, 'utf8');
  const body = buildBody({ out, applied: env.CAFE_APPLIED, status: env.CAFE_STATUS });
  await github.rest.issues.createComment({
    issue_number: Number(env.CAFE_PR),
    owner: context.repo.owner,
    repo: context.repo.repo,
    body,
  });
}

module.exports = { buildBody, post };
