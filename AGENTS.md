# dotvpn-relay

In-country stealth hop. Module `github.com/payam-foundation/dotvpn-relay`, binary `dotvpn-relay`. Depends on `dotvpn-wire` only.

## Commands

```sh
go build ./... && go vet ./...
go test -race -count=1 ./...
```

`go.mod` pins an exact `dotvpn-wire` tag and has no `replace`. For side-by-side work use an untracked `go.work` in the parent directory (see CONTRIBUTING.md). CI tests the pinned wire tag and wire `main`.

## Invariants

- Holds no client or admin code. Do not import anything that belongs to core or client.
- Stores no secrets beyond its own identity key and control's public key; no static shared key (ADR-012, ADR-013). `control_url` is an optional override (empty → ctrl.dotvpn.org/api); `beat_mode` is the beat switch (ADR-014). Admin `enroll` defaults to no override + `disabled`. Community `register` stores the URL used and `beat_mode=normal`.
- No access logs, no client IPs, no version banner, no domains or keys in errors or metrics.
- Unauthenticated, invalid, replayed or probing connections are replayed byte for byte to the decoy, never closed or reset; timing stays uniform (ADR-015).
- `mode` is `l7` (default), `l4` or `hybrid` (ADR-028). Mode constants live in `internal/config`; admin validates the same strings. Hybrid ports must not overlap; config load refuses it. ADR-015 holds in l7 only: l4 forwards probes to the node.
- Every privileged action (nft, sysctl, systemd, file writes under `/etc` and `/usr`) goes through `internal/sys.Runner`. Tests use its fake; no code shells out or writes system files directly. `tune` and `uninstall` act only on what they recorded.
- The nft table name derives from the program name (lowkey installs stay neutral); never hardcode it.
- The built-in decoy is for tests. Production runs `-decoy` in front of a real web server (ADR-016).

## Shared rules

- Static builds: `CGO_ENABLED=0`, `-trimpath`. Docker base images pinned by digest, distroless, non-root.
- Secrets never go in the repo, unit files, env files or CI. Config files are written 0640 (root-owned, service group readable).
- Go style: stdlib first, no new dependency for what a few lines do, no placeholder code. Mark deliberate shortcuts with a `ponytail:` comment naming the ceiling and the upgrade path.
- Each repo is its own git repo and Go module. Sibling repos live next to this one; do not import across core, relay and client. Anything two of them must agree on goes in `dotvpn-wire`.

## Docs

Design notes: README. Decision record: ADR-028 in `dotvpn-lab/docs/ADR.md`.

Ops commands: `setup`, `doctor [-fix] [-json]`, `tune plan|apply|revert`, `uninstall [-yes]`. Layout: `internal/{sys,host,netprobe,doctor,tune,l4}`, commands in `cmd/dotvpn-relay`.

## CI

- pull_request: test (pinned, main), security, cross, neutral, shellcheck, `pr-title`, `dco`. tag `v*`: release. schedule: weekly.
- Required checks (exact names; renaming one needs a ruleset edit): `test (main)`, `test (pinned)`, `security`, `cross (linux/amd64)`, `cross (linux/arm64)`, `neutral`, `shellcheck`, `pr-title`, `dco`.
- `main` is not re-tested on push; strict up-to-date merges make the PR run authoritative.
- Lab: see CONTRIBUTING.md before dispatching.

## Flow

Pull requests only, never push to `main`. PR title is a Conventional Commit, commits are signed off (`git commit -s`), merges are squash-only. Releases come from release-please. See `CONTRIBUTING.md`.

## Release notes

PRs include a `## Release notes` section (or `none`). Before merging a release-please PR, curate `CHANGELOG.md` into Added/Changed/Fixed and Upgrade notes. Never hand-tag. 
