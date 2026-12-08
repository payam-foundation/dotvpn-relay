# Contributing

Thanks for helping. dotvpn is source-available under the PolyForm Noncommercial License 1.0.0 (see `LICENSE`).

## Ground rules

- Open an issue before a large change. Small fixes can go straight to a pull request.
- Keep changes minimal: standard library first, no new dependency for what a few lines do, no placeholder code.
- Anything that two components must agree on belongs in `dotvpn-wire`. Do not import across `dotvpn-core`, `dotvpn-relay` and `dotvpn-client`.
- Never commit secrets, real hostnames or real IP addresses. Use documentation values (`example.com`, `203.0.113.0/24`).
- Security issues: follow `SECURITY.md`, not a public issue.

## Development

See the "Development" section of `README.md` for build and test commands. Run the full test suite for the repository you changed and, for `dotvpn-wire` changes, for its dependants and `dotvpn-lab` as well.

## Workflow

`main` is protected: no direct pushes. Every change is a pull request.

1. Branch from `main` as `type/short-slug` (`feat/`, `fix/`, `docs/`, `ci/`, `chore/`). External contributors fork.
2. Commit with sign-off: `git commit -s`.
3. Open a PR. The title must be a Conventional Commit (`feat: add X`, `fix(tunnel): Y`); it becomes the squash commit on `main`. Breaking change: `feat!: ...`.
4. Required checks (tests, security, PR title, DCO) must pass. Merges are squash-only with a linear history.
5. Releases are automated: release-please opens a release PR from the Conventional Commits on `main` (changelog and version bump). Merging it creates the tag `vX.Y.Z` and the release; the tag triggers the signed build. Never tag by hand.

`dotvpn-wire` releases first; dependants pin an exact wire tag in `go.mod` and Dependabot opens the bump PR.

## Release notes

Feature and fix PRs must include a `## Release notes` section (or `none`).
When release-please opens `chore(main): release X.Y.Z`, edit `CHANGELOG.md` on
that PR before merge: rewrite squash titles into clear Added/Changed/Fixed
bullets and Upgrade notes (Stalwart-style). Do not hand-create tags; do not
open many parallel micro-PRs on the same files just to inflate the changelog.

### CI

Required checks (exact names; renaming one needs a ruleset edit): `test (main)`, `test (pinned)`, `security`, `cross (linux/amd64)`, `cross (linux/arm64)`, `neutral`, `shellcheck`, `pr-title`, `dco`.

`main` is not re-tested on push, so the PR run is the only CI before a merge. Run `go vet ./... && go test -race -count=1 ./...` locally first and let CI confirm it.

The lab does not run on PRs. When a change can affect it, run `make lab-docker PKGS="./suites/netns ./suites/leak"` in `dotvpn-lab` first, then dispatch once per branch: `gh workflow run lab -R payam-foundation/dotvpn-lab --ref <branch> -f node_ref=<sha>`. A dispatch costs about 12 min plus up to 40 min for `lab-linux`; a second dispatch on the same ref cancels the first.

### Side-by-side checkouts and worktrees

`go.mod` never carries a `replace`. To work on several repos at once, keep them as siblings and put an untracked `go.work` in the parent directory:

```sh
cd .. && go work init ./dotvpn-wire ./dotvpn-core ./dotvpn-relay ./dotvpn-client ./dotvpn-lab
```

Use a git worktree per task so the main checkout stays clean. Keep worktrees outside the repos:

```sh
git worktree add ../.worktrees/<repo>/<slug> -b <type>/<slug> origin/main
git worktree remove ../.worktrees/<repo>/<slug>   # after the PR merges
```

Inside a worktree the parent `go.work` does not list it, so run Go there with `GOWORK=off` (the pinned wire tag) or create a task-local `go.work` listing the worktrees you need.


### Dependabot and private lab

`evasion-gate` clones private `dotvpn-lab`. Add repository secret `CI_TOKEN` under
**Settings → Secrets and variables → Dependabot** (same PAT used for release-please)
so Dependabot PRs can run the gate. Without it, Dependabot evasion runs fail to clone lab.

## Licence of contributions

By submitting a contribution you agree that it is licensed to Payam Foundation and to everyone else under the same terms as the repository, and that you have the right to submit it. Sign off commits with `git commit -s` (Developer Certificate of Origin).
