# GitHub Issues Sync

`arh sync github-issues` turns remediation tasks into GitHub Issue payloads.

Preview without network or repository mutation:

```bash
arh sync github-issues --repo example-org/example-repo --dry-run --out exports/github-issues.json
```

## Compare with a local observation

`arh sync preview --repo owner/repo --state observed.json` prints a plan without
contacting GitHub. Start with `{}` only when simulating an empty repository.
The stable key combines repository, group fingerprint and task cycle. For a known
issue, supply an object under that key with `number`, `baseline` and `current`.
The last two values are the SHA-256 digests of the previously acknowledged and
currently observed managed payload. Set `closed` or `uncertain` when applicable.

The plan proposes `create`, `update`, `unchanged`, `conflict` or `reconcile`.
Human edits and a closed issue remain conflicts. An uncertain response requires
reconciliation. The Hub proposes its title, body and labels from local work.
Remote assignees, comments and state remain under human control.

The separate `--no-dry-run` path creates issues and requires explicit authorization.
It does not consume this plan or reconcile existing issues automatically.

Review the dry-run artifact before any separately authorized write. Keep credentials
out of command arguments, local reports and version control.
