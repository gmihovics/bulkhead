# Contributing

## Branching

Bulkhead uses a single long-lived branch, `main`, with short-lived branches
merged into it (often called GitHub flow or trunk-based development).

- **`main` is always releasable.** Everything on it has passed the checks
  below.
- **All work happens on a branch from `main`:** `feature/<name>` for new work
  (features, refactors, docs, tests) and `bugfix/<name>` for fixes. Use short,
  lowercase, hyphenated names: `feature/sni-check`, `bugfix/exec-exit-code`.
- **Never commit directly to `main`.** Merge with `--no-ff`, so each change
  stays visible as a unit in history.
- **Keep branches small and short-lived.** Rebase on `main` if a branch falls
  behind before merging. Work that is not ready for users goes behind a flag
  rather than living on a long branch.
- **Delete branches once merged.**

### Day to day

```sh
git switch main && git pull
git switch -c feature/my-change
# ... commit ...
make vet test e2e
git switch main && git pull
git merge --no-ff feature/my-change
git push origin main
git branch -d feature/my-change
git push origin --delete feature/my-change   # if it was pushed
```

### Releases

A release is an annotated tag on `main`. Versions follow
[Semantic Versioning](https://semver.org/); while the project is pre-1.0,
minor versions may change behavior.

```sh
git switch main && git pull
git tag -a v0.2.0 -m "Bulkhead 0.2.0"
git push origin v0.2.0
```

To patch an older release, branch from its tag, fix, tag the result, and
merge the fix into `main` as well:

```sh
git switch -c bugfix/0.2.1 v0.2.0
# ... fix, test ...
git tag -a v0.2.1 -m "Bulkhead 0.2.1"
git push origin v0.2.1
git switch main && git merge --no-ff bugfix/0.2.1 && git push origin main
```

## Before merging

Every merge into `main` must pass:

```sh
make vet     # host, Linux and the e2e suite
make test    # unit tests, race detector
make e2e     # boots real sandboxes; needs a kernel, Docker and network
```

CI runs formatting, vet, the unit tests and both builds (Linux and macOS) on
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
