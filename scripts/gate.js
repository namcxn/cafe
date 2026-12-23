// Decides whether the action should run for this event and which PR it targets.
// Sets outputs: run ('true'|'false'), pr (PR number as string, when known).
const TRUSTED = ['OWNER', 'MEMBER', 'COLLABORATOR'];
const PLAN_CMD = /^\s*\/cafe\s+plan\b/;

module.exports = function gate({ context, core }) {
  core.setOutput('run', 'false');

  if (context.eventName === 'issue_comment') {
    const p = context.payload;
    if (p.action !== 'created' || !p.issue.pull_request) return;
    if (!PLAN_CMD.test(p.comment.body)) return;
    if (!TRUSTED.includes(p.comment.author_association)) {
      core.warning(`ignoring /cafe plan from ${p.comment.user.login} (${p.comment.author_association})`);
      return;
    }
    core.setOutput('pr', String(p.issue.number));
  } else if (context.eventName === 'pull_request') {
    core.setOutput('pr', String(context.payload.pull_request.number));
  }

  core.setOutput('run', 'true');
};
