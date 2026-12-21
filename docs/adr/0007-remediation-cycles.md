# ADR 0007. Preserve each remediation cycle and its evidence

Implemented locally for evaluation. The workspace uses the existing JSON payload columns.

## Decision

A confirmed observation after closure creates a successor task. Mutating the old task in place would mix prior validation with new work. The successor records its predecessor, cycle number and observation. One transaction covers correlation, task creation and audit. Attachment, review, withdrawal and closure each have their own transaction.

The service binds the artifact digest to the group fingerprint, task and cycle. A reviewer can withdraw a validation with a reason and attach fresh evidence. A hold ending through expiration restores eligible work without recording a new observation. Supplier declarations stay separate from the actionable population.

## Compatibility and recovery

New payload fields have defaults for older records. A historic attachment lacking the binding requires fresh review before closure. A previously validated task can be returned for fresh evidence. Prior closed tasks remain available. A legacy exception request with no verifiable subject requires a fresh request.

Back up the SQLite workspace before upgrading. Older readers can reject the new payload fields. Restore the matching backup and application version together to roll back. A transaction cannot freeze a file outside SQLite. Preserve the source artifact and independently review its contents.

## Verification

The cycle, exception, reporting and replay suites exercise interruption during writes, changed proof, repeated observations, expiry at the boundary and changes of ownership. The integration scenario keeps a closed task unchanged when policy is recalculated.
