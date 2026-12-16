# Contributing

## Branching

Bulkhead uses a single long-lived branch, `main`, with short-lived branches
merged into it (often called GitHub flow or trunk-based development).

- **`main` is always releasable.** Everything on it has passed the checks
  below.
- **All work happens on a branch from `main`:** `feature/<name>` for new work
  (features, refactors, docs, tests) and `bugfix/<name>` for fixes. Use short,
  lowercase, hyphenated names: `feature/sni-check`, `bugfix/exec-exit-code`.
- **Changes reach `main` only through pull requests.** `main` is protected:
  both CI jobs must pass on a branch that is up to date with `main`, direct
  pushes and force pushes are refused, and this applies to admins too. Merge
  with a merge commit (not squash or rebase), so each change stays visible as
  a unit in history.
- **Keep branches small and short-lived.** Rebase on `main` if a branch falls
  behind before merging. Work that is not ready for users goes behind a flag
  rather than living on a long branch.
- **Merged branches are deleted automatically** on GitHub; delete your local
  copy.

### Day to day

```sh
git switch main && git pull
git switch -c feature/my-change
# ... commit ...
make vet test e2e                       # e2e is not run by CI
git push -u origin feature/my-change
gh pr create --title "Add SNI check" --body "Why and what changed."
gh pr checks --watch                    # wait for CI
gh pr merge --merge --delete-branch     # merge commit; switches you back to main
git pull
```

The repository uses SHA-256 object IDs, which `gh pr create --fill` cannot
read yet; pass `--title` and `--body` instead.

If `main` moved while your branch was open, update the branch first
(`git rebase main` and force-push the branch, or `gh pr update-branch`).

### Releases

A release is an annotated tag on `main`. Versions follow
[Semantic Versioning](https://semver.org/); while the project is pre-1.0,
minor versions may change behavior.

```sh
git switch main && git pull
git tag -a v0.2.0 -m "Bulkhead 0.2.0"
git push origin v0.2.0
```

To patch an older release, branch from its tag, fix and tag it there, then
bring the fix into `main` through a pull request as usual:

```sh
git switch -c bugfix/0.2.1 v0.2.0
# ... fix, test ...
git tag -a v0.2.1 -m "Bulkhead 0.2.1"
git push origin v0.2.1 bugfix/0.2.1
gh pr create --base main --head bugfix/0.2.1 --title "Fix ..." --body "..."
```

## Before merging

Every merge into `main` must pass these locally; CI enforces the first two:

```sh
make vet       # host, Linux and the e2e suite
make test      # unit tests, race detector
make web-test  # web UI type-check and unit tests (when web/ changed)
make e2e       # boots real sandboxes; needs a kernel, Docker and network
```

Web UI dependencies are pinned to exact versions in `web/package.json` and
locked in `web/package-lock.json`. Install scripts are off unless listed in
`allowScripts`. Keep runtime dependencies few: each one ships inside
`bulkhead-web`.

CI runs formatting, vet, the unit tests, the web UI checks and build, and both builds (Linux and macOS) on
every push to `main` and every pull request. It cannot run `make e2e`, which
boots real VMs, so that one is on you before merging.

`make e2e` currently runs on macOS. Changes to the Linux backend
(`internal/vmm/cloudhv`) cannot be verified end to end until it is validated
on a KVM host; say so in the merge commit.

## Commits

- Subject line in the imperative, under about 72 characters: "Add SNI check
  to egress tunnels".
- A body explaining why, when it is not obvious from the diff.
- One logical change per commit where practical.

## Code

- Keep packages cohesive; the layout table in the README says what lives where.
- Security-relevant behavior (egress policy, credentials, the guest boundary)
  needs a test, unit or e2e, that would fail if it regressed.
- Run `gofmt`; `make vet` must be clean.
