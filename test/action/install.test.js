const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { runScript } = require('./helpers.js');

// Fake curl: logs the URL, writes the asset (or a matching/mismatching checksum file).
const curl = `
url="\${@: -1}"; file="\${url##*/}"
echo "$url" >> "$CURL_LOG"
if [[ "$file" == *.sha256sum.txt ]]; then
  if [ -n "\${BAD_SUM:-}" ]; then echo "0000000000000000000000000000000000000000000000000000000000000000  \${file%.sha256sum.txt}" > "$file"
  else sha256sum "\${file%.sha256sum.txt}" > "$file"; fi
else echo '#!/bin/sh' > "$file"; echo 'echo fake-cafe' >> "$file"; fi
`;

const install = (env) => {
  const r = runScript('install.sh', {
    env: { CAFE_VERSION: 'latest', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', ...env },
    stubs: { curl },
  });
  return r;
};
// CURL_LOG needs a per-run path; derive after the fact.
const withLog = (env) => {
  const log = require('node:path').join(require('node:os').tmpdir(), `curl-${process.pid}-${Math.random()}.log`);
  fs.writeFileSync(log, '');
  const r = install({ CURL_LOG: log, ...env });
  return { r, urls: fs.readFileSync(log, 'utf8').split('\n').filter(Boolean) };
};

test('latest resolves to the latest/download URL for the runner platform', () => {
  const { r, urls } = withLog({});
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(urls, [
    'https://github.com/namcxn/cafe/releases/latest/download/cafe-linux_amd64',
    'https://github.com/namcxn/cafe/releases/latest/download/cafe-linux_amd64.sha256sum.txt',
  ]);
});

test('pinned version uses the tag URL', () => {
  const { urls } = withLog({ CAFE_VERSION: 'v0.1.12.4' });
  assert.equal(urls[0], 'https://github.com/namcxn/cafe/releases/download/v0.1.12.4/cafe-linux_amd64');
});

for (const [os, arch, asset] of [
  ['macOS', 'ARM64', 'cafe-darwin_arm64'],
  ['macOS', 'X64', 'cafe-darwin_amd64'],
  ['Linux', 'ARM64', 'cafe-linux_arm64'],
]) {
  test(`${os}/${arch} -> ${asset}`, () => {
    const { urls } = withLog({ RUNNER_OS: os, RUNNER_ARCH: arch });
    assert.ok(urls[0].endsWith(`/${asset}`), urls[0]);
  });
}

test('installs an executable named cafe and adds its dir to PATH', () => {
  const { r } = withLog({});
  const bin = `${r.githubPath}/cafe`;
  assert.ok(fs.statSync(bin).mode & 0o111, 'binary must be executable');
  assert.equal(r.githubPath, `${r.files.RUNNER_TEMP}/cafe-bin`);
});

test('unsupported OS fails', () => {
  const { r } = withLog({ RUNNER_OS: 'Windows' });
  assert.notEqual(r.status, 0);
  assert.match(r.stdout, /unsupported runner OS/);
});

test('unsupported arch fails', () => {
  const { r } = withLog({ RUNNER_ARCH: 'X86' });
  assert.notEqual(r.status, 0);
  assert.match(r.stdout, /unsupported runner arch/);
});

test('checksum mismatch fails and does not add to PATH', () => {
  const { r } = withLog({ BAD_SUM: '1' });
  assert.notEqual(r.status, 0);
  assert.equal(r.githubPath, '');
});
