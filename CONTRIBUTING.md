# Contributing

## Branching: git flow

Bulkhead uses [git flow](https://nvie.com/posts/a-successful-git-branching-model/).

| Branch | Purpose | Created from | Merges into |
| --- | --- | --- | --- |
| `main` | Released code only. Every commit is a tagged release. | | |
| `develop` | Integration branch; the next release takes shape here. | `main` | |
| `feature/<name>` | New work: features, refactors, docs, tests. | `develop` | `develop` |
| `bugfix/<name>` | Fixes for unreleased work. | `develop` | `develop` |
| `release/<version>` | Stabilizing a release: version bumps, last fixes, notes. | `develop` | `main` and `develop` |
| `hotfix/<version>` | Urgent fixes to a release. | `main` | `main` and `develop` |

Rules:

- Never commit directly to `main` or `develop`; merge into them.
- Merge with `--no-ff` so each feature stays visible as a unit in history.
- Use short, lowercase, hyphenated names: `feature/sni-check`,
  `bugfix/exec-exit-code`, `release/0.2.0`, `hotfix/0.2.1`.
- Keep feature branches short-lived; rebase on `develop` if they fall behind
  before merging.
- Delete branches once merged.

### Day to day

```sh
git switch develop && git pull
git switch -c feature/my-change
# ... commit ...
make vet test e2e
git switch develop && git pull
git merge --no-ff feature/my-change
git push origin develop
git branch -d feature/my-change
git push origin --delete feature/my-change   # if it was pushed
```

### Releases

Versions follow [Semantic Versioning](https://semver.org/); while the
project is pre-1.0, minor versions may change behavior. Tags are
`v<version>`.

```sh
git switch -c release/0.2.0 develop
# final fixes only; update the release notes
git switch main && git merge --no-ff release/0.2.0
git tag -a v0.2.0 -m "Bulkhead 0.2.0"
git switch develop && git merge --no-ff release/0.2.0
git push origin main develop v0.2.0
git branch -d release/0.2.0
```

Hotfixes work the same way, but branch from `main`.

The repository's git config carries the git-flow settings, so with the
[git-flow tool](https://github.com/petervanderdoes/gitflow-avh) installed the
same steps are `git flow feature start my-change`, `git flow release start
0.2.0`, and so on. A fresh clone needs `git flow init -d` once.

## Before merging

Every merge into `develop` should pass:

```sh
make vet     # host, Linux and the e2e suite
make test    # unit tests, race detector
make e2e     # boots real sandboxes; needs a kernel, Docker and network
```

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
