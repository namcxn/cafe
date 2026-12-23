# cafe
CLI for manage cloudflare records by jsonnet


### How to?

* Install the CLI

```
go install github.com/duythinht/cafe/cmd/cafe
```

* Configuration by those environment
  * CLOUDFLARE_API_TOKEN: token, get from cloudflare
  * ZONES_DIR: folder of zones, contains jsonnet files of records definition, default is `./zones`
  * CAFE_CONFIRM: yes/no, apply to cf (default no, which just dry run)

* RUN, example:

```
♺ duythinht[at]factory ♺ ~/workspace/github.com/duythinht/cafe ♺  ❯
❯❯❯ CAFE_CONFIRM=yes go run cmd/cafe/main.go
Those records will be deleted:
ZONE        TYPE    TTL   NAME                    CONTENT
0x7e6.com   A       1     hello.0x7e6.com         104.21.23.167
0x7e6.com   TXT     1     just-txt.0x7e6.com      hello-world!

Those records will be created:
ZONE        TYPE    TTL   NAME                    CONTENT
0x7e6.com   A       1     hello.0x7e6.com         104.21.13.167
0x7e6.com   TXT     1     just-txt.0x7e6.com      ok-hello-world!
deleting 0x7e6.com   A       1     hello.0x7e6.com         104.21.23.167...
deleting 0x7e6.com   TXT     1     just-txt.0x7e6.com      hello-world!...
creating 0x7e6.com   A       1     hello.0x7e6.com         104.21.13.167... true
creating 0x7e6.com   TXT     1     just-txt.0x7e6.com      ok-hello-world!... true
```

### Why not terraform

Cause tf is too slow, it's terrible.

## GitHub Action

One step handles both flows: on `pull_request` it runs a dry-run plan and comments it on the PR; on `push` it applies.

```yaml
name: DNS
on:
  pull_request:
    branches: [master]
    paths-ignore: ['**/*.md', '**/CODEOWNERS']
  push:
    branches: [master]
  issue_comment:
    types: [created]   # enables "/cafe plan" re-runs

permissions:
  contents: read
  pull-requests: write

jobs:
  cafe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: namcxn/cafe@v1
        with:
          cloudflare-api-token: ${{ secrets.CLOUDFLARE_API_TOKEN }}
```

| Input | Default | Description |
|---|---|---|
| `version` | `latest` | cafe release tag to download |
| `zones-dir` | `./zones` | Jsonnet zone files (`ZONES_DIR`) |
| `confirm` | `auto` | `auto`: apply on `push`, plan otherwise; `yes`/`no` force it (`CAFE_CONFIRM`) |
| `token-source` | `env` | `env`, `1password` or `vault` (`-token`) |
| `cloudflare-api-token` | | Cloudflare token (`CLOUDFLARE_API_TOKEN`) |
| `comment` | `true` | post the plan as a PR comment (one comment per PR, updated on every run) |

Comment `/cafe plan` on a pull request to re-run the plan. This needs the `issue_comment` trigger above (the action can't subscribe to events itself). Only `OWNER`/`MEMBER`/`COLLABORATOR` comments are honored, and the PR's merge ref (`refs/pull/N/merge`) is checked out. Keep `actions/checkout` in the job for the other events; for comment events the action re-checks out the PR itself. Other comments make the action a no-op.

Every run (plan or apply, including `push`) also writes the report to the workflow run's **job summary**; long output is truncated in the PR comment (GitHub's 65536 char limit) and kept in full in the summary.

Outputs: `status` (`OK`/`FAILED`) and `applied` (`true`/`false`). The step fails after commenting if cafe fails.

For `1password`/`vault`, set their env vars (e.g. `OP_SERVICE_ACCOUNT_TOKEN`, `VAULT_ADDR`) on the step with `env:`.
Runners: Linux/macOS, amd64/arm64 (needs `curl`). A release must exist first (push a `vX.Y.Z` tag).
