# Repository Guidelines

## Project Overview
`cafe` is a small Go CLI that syncs Cloudflare DNS records to a declarative desired state written in Jsonnet (a Terraform replacement). It **dry-runs by default**; a changed record is one delete plus one create, never an in-place update.

Module: `github.com/namcxn/cafe` (`go 1.27.3`). The README still says `github.com/duythinht/cafe`, which is stale.

## Architecture & Data Flow
Everything is one linear, sequential `main()` in `cmd/cafe/main.go`. There are no goroutines, no DI and no interfaces. The client, Jsonnet VM and token source are built inline.

1. `lib.GetCloudflareToken()` resolves the API token. The `-token` flag (`env` default, `1password`, `vault`) is a package-level global in `lib/token.go`, registered on the global FlagSet just by importing `lib`.
2. Fetch remote state: `Zones.List`, then `DNS.Records.List` per zone → `cfRecords`. There is no pagination handling `[INFERENCE]`.
3. Load desired state: walk `ZONES_DIR` (default `./zones`), run `vm.EvaluateFile` on each `*.jsonnet`, and unmarshal into `[]dns.RecordResponse` → `dfRecords`. The zone is derived by `getZoneName` (last two labels of the name). A record whose zone isn't in the account makes the run exit 1.
4. Diff with hash sets (`Set[T]`):
   - `nt(r)` is the "managed slot" (name + type). A, CNAME and DEPRECATED share the slot `name-X`.
   - `hash(r)` is an md5 of zone, type, TTL, name and content. MX adds priority; A and CNAME add proxied.
   - Remote records in a managed slot whose hash isn't desired go to `deleting`. Desired records not already stored go to `adding`.
   - Remote records outside any managed slot are never touched.
   - Pseudo-type `DEPRECATED` deletes matching remote records and is never created.
   - Duplicate CNAMEs are fatal.
5. Print the delete and create tables. Apply only when `CAFE_CONFIRM=yes`, deleting first and then creating.

Token sources (`lib/token.go`):
- `env`: `CLOUDFLARE_API_TOKEN`.
- `1password`: `OP_SERVICE_ACCOUNT_TOKEN` and `CF_1PASSWORD_ITEM` (an `op://vault/item/field` reference).
- `vault`: `VAULT_ADDR`, `VAULT_TOKEN`, `CLOUDFLARE_VAULT_PATH` (required) and `CLOUDFLARE_VAULT_KEY` (default `token`). It reads `secret.Data[key]` directly and does not unwrap KV v2 `data.data` `[INFERENCE]`.

## Key Directories
- `cmd/cafe/`: the CLI (`package main`).
- `lib/`: token retrieval (`package lib`).
- `zones/`: Jsonnet library `cafe.libsonnet` plus `*.jsonnet.sample` templates.
- `.github/workflows/`: release only.
- `graft/`, `.claude/`, `.agents/`, `.mcp.json`, `skills-lock.json`: gitignored agent tooling. Ignore them for project work.

## Development Commands
```sh
go build ./...                          # compile check
go vet ./...                            # only static check available
go run ./cmd/cafe                       # dry run
CAFE_CONFIRM=yes go run ./cmd/cafe      # apply (mutates Cloudflare; confirm with the user first)
go run ./cmd/cafe -token=vault          # pick a token source
cp zones/0x97a.com.jsonnet.sample zones/<domain>.jsonnet   # new zone file
```
There is no Makefile, no linter config and no task runner. Release by pushing a `vX.Y.Z` tag.

## Code Conventions & Common Patterns
- **Errors:**
  - `lib` returns errors wrapped with `fmt.Errorf("failed to ...: %w", err)`, with lowercase messages.
  - `main` never returns errors. It calls `log.Fatal`/`log.Fatalf`, or `fmt.Printf` followed by `os.Exit(1)`.
- **Config:** env vars in UPPER_SNAKE (`ZONES_DIR`, `CAFE_CONFIRM`, `CLOUDFLARE_API_TOKEN`), plus the single `-token` flag.
- **Naming:**
  - Short locals in `main()`: `cfRecords` is remote (Cloudflare) and `dfRecords` is desired.
  - Terse helpers: `nt`, `hash`.
- **Context:** `main` uses a single `context.Background()`. `lib` creates its own and takes none.
- **Jsonnet records:**
  - Each file evaluates to an array of flat record objects: `zone_name, name, content, type, proxied, [priority], ttl`.
  - Build them with `cafe.zone('<zone>')`, which has methods `a`, `cname`, `txt`, `mx` and `deprecated`.
  - TTL `1` means automatic.
- **Gotchas to avoid or fix carefully:**
  - The `filepath.Walk` callback dereferences `info` before checking `err`.
  - `getZoneName` breaks on multi-part TLDs such as `.co.uk`.
  - The local `token`/`zones` variables shadow the imports.
  - The delete and create table-printing blocks are copy-pasted.
  - Changing `hash` or `nt` changes diff semantics: a bad edit causes mass delete and recreate.

## Important Files
- `cmd/cafe/main.go`: all sync logic.
- `lib/token.go`: token providers.
- `zones/cafe.libsonnet`: record-building DSL.
- `zones/0x97a.com.jsonnet.sample`: template for per-zone files.
- `.github/workflows/release.yml` and `build-template.yml`: tag-triggered builds for linux and darwin on amd64 and arm64, with sha256 files.
- `.gitignore`: never commit `cafe` (the binary), `.env`, `.envrc`, `.cafe` or `*0x*.com.jsonnet` (real zone files).

## Runtime/Tooling Preferences
- Go modules only. The release workflow asks for Go `>=1.23.0` with check-latest, while `go.mod` says 1.27.3.
- Direct deps: `cloudflare-go/v6`, `go-jsonnet`, `onepassword-sdk-go`, `hashicorp/vault/api`.
- Never commit secrets or real zone files. Don't run the apply mode unprompted.

## Testing & QA
- Go: `go test ./...` (`cmd/cafe/main_test.go`) covers the pure helpers (`hash`, `nt`, `getZoneName`, `Set`) and evaluates `zones/cafe.libsonnet`. The diff logic is still inline in `main()` and untested.
- GitHub Action (`action.yml`, composite): logic lives in `scripts/` (`gate.js`, `comment.js`, `install.sh`, `run.sh`) so it is testable. Keep `action.yml` thin and put new logic in `scripts/`.
  - Run: `node --test 'test/action/*.test.js'` (Node built-in runner, no deps; bash scripts are driven with stubbed `curl`/`cafe` via `test/action/helpers.js`).
- CI: `.github/workflows/test.yml` runs `go vet`, `go test` and the action tests on PRs and pushes to master. `release.yml` only builds on `v*.*.*` tags.
- Never run apply mode (`CAFE_CONFIRM=yes`) as a test.
