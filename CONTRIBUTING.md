# Contributing

```bash
pip install -e ".[dev]"
ruff check --select F pcapper tests
pytest -q                     # add -m "not slow" to skip the subprocess tests
```

The tests run on small synthetic captures built by `tests/make_fixtures.py`. No real traffic is committed, ever. `.gitignore` is an allow-list, so carved files, decrypted streams, key logs and case exports stay out of the repo; a new kind of file has to be added there on purpose. `tests/rollup_check.py` runs the deep `-summarize` checks over every analysis on composite captures built from the ICS-pcaps collection.

## Pull requests, also from more than one machine

1. **Start from an up-to-date `main`:** `git switch main && git pull --ff-only`, then `git switch -c <topic>`.
2. **Add release notes under `## Unreleased`** in CHANGELOG.md, and leave the version alone. The changelog merges as a union, so two branches that both added entries do not conflict.
3. **Only if GitHub reports a conflict:** `git fetch && git merge origin/main` on the branch, push, and review the merged `## Unreleased` section. A PR that is merely behind `main` merges as it is.
4. **Squash-merge**, or turn on auto-merge to merge once the checks pass. GitHub deletes the branch; then, on each machine: `git switch main && git pull --ff-only && git fetch --prune && git branch -D <topic>`.
5. **Release:** set `__version__` in `pcapper/__init__.py` (the only copy of the version) and add a `## X.Y.Z — date` heading directly below `## Unreleased`, which stays the top heading. After that PR merges: `git switch main && git pull --ff-only && git tag -a vX.Y.Z -m "pcapper X.Y.Z" && git push origin vX.Y.Z && gh release create vX.Y.Z --verify-tag`, with the changelog section as the release notes.
