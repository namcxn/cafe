const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const SCRIPTS = path.resolve(__dirname, '../../scripts');

// Runs a script with a sandboxed PATH where `stubs` (name -> shell body) shadow real commands.
function runScript(script, { env = {}, stubs = {} } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cafe-test-'));
  const bin = path.join(tmp, 'stubs');
  fs.mkdirSync(bin);
  for (const [name, body] of Object.entries(stubs)) {
    fs.writeFileSync(path.join(bin, name), `#!/usr/bin/env bash\n${body}\n`, { mode: 0o755 });
  }
  const files = {
    GITHUB_OUTPUT: path.join(tmp, 'github_output'),
    GITHUB_PATH: path.join(tmp, 'github_path'),
    RUNNER_TEMP: path.join(tmp, 'runner'),
  };
  fs.mkdirSync(files.RUNNER_TEMP);
  for (const f of ['GITHUB_OUTPUT', 'GITHUB_PATH']) fs.writeFileSync(files[f], '');

  const res = spawnSync('bash', [path.join(SCRIPTS, script)], {
    env: { PATH: `${bin}:${process.env.PATH}`, ...files, ...env },
    encoding: 'utf8',
  });
  const read = (f) => fs.readFileSync(files[f], 'utf8');
  return {
    ...res,
    tmp,
    files,
    githubOutput: Object.fromEntries(
      read('GITHUB_OUTPUT').split('\n').filter(Boolean).map((l) => l.split(/=(.*)/s).slice(0, 2)),
    ),
    githubPath: read('GITHUB_PATH').trim(),
  };
}

module.exports = { runScript };
