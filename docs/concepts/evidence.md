# Evidence

Every priority class requires reviewed evidence before closure.

## The contract

A task can only reach `closed` through `validated`, and `arh tasks validate` only succeeds
when the task has at least one piece of evidence that is both:

- **`verdict = pass`** for a readable, nonempty file whose current SHA-256 matches the attachment
- **confidence `medium` or `high`** — a `low` confidence record never satisfies validation.

Validation checks the group fingerprint, task ID, cycle and current bytes. Closure checks
the same evidence IDs again. The file path is local and absolute. A changed or missing
file blocks closure. The operator remains responsible for verifying the meaning of the
result and the version it covers. `--actor` records a declared name without authenticating it.

| Review material | Reviewer check |
| --- | --- |
| Test result | Match the target and version, expected behavior and outcome. |
| Follow-up report | Match the producer, coverage, target and observation date. |
| Older attachment without a digest | Attach current evidence and repeat validation. |

The attachment type is a description. No automatic parser certifies these claims.
To replace a proof set, run `arh tasks withdraw-validation TASK-001 --actor reviewer --reason "outdated report"`.
This preserves the earlier rows and requires a fresh attachment.

## Why a confidence label is not proof

`arh evidence attach` records the *verdict it observed*, not the confidence you asserted.
If the artifact does not exist at the given path, the evidence is stored as
`verdict=inconclusive, confidence=low` and the command warns on stderr:

```console
$ arh evidence attach --task TASK-001 --type scan --path missing.sarif --confidence high
Attached EV-BCA2D8A1A1
Warning: artifact not found at 'missing.sarif'. Recorded as verdict=inconclusive,
confidence=low; it will not satisfy `arh tasks validate`.
```

Without this, `--confidence high` over a non-existent file would be indistinguishable from
a real verified fix.

Inspect what is actually attached at any time:

```bash
arh evidence list --task TASK-001
```

## The state machine

Status changes go through the declared lifecycle tables in `domain/lifecycle.py`, which are
the single source of truth:

```text
task:   open ──▶ in_progress ──▶ validated ──▶ closed
                      ▲              (only door into closed)
                   blocked
group:  open ──▶ resolved ──▶ closed
```

Attaching the first piece of evidence moves a task from `open` to `in_progress` — that is
the point at which remediation work has demonstrably started.

Closing a task carries its `FindingGroup` through `resolved` on the way to `closed`. The
group never jumps straight from `open` to `closed`, and it is never routed through
`accepted_risk`, which records a different decision entirely.

A confirmed recurrence creates a new task linked to the closed predecessor.
The successor starts with an empty proof set. Retained evidence is available for audit.

## Exit codes

| Situation | Exit code |
|---|---|
| Closure succeeded | 0 |
| Task not validated, evidence missing, or task already closed | 2 |
