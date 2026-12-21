# ADR 0008. Preserve identity across manual regrouping

Implemented locally for evaluation. No new tables are required.

## Context

Removing a group after a merge lost the key needed to recognize the next
observation. It could also leave an existing task without a group. Reassigning
all its records to another ID would change the meaning of past decisions.

## Decision

Keep the original group and its lifecycle state. Its `payload.merged_into`
points to the next group. Correlation resolves these links before computing
memberships, including when several groups merge in succession. A split
separates the specified observation. Direct lookup retains the old ID.
Lists and workload totals use the surviving groups.

A merge with two open tasks keeps the left task and the earlier deadline.
The right task remains in the history as `superseded`. When only the right
group has a task, it moves to the survivor. Neither action records a fix.
Record the decision and its audit entry in one transaction. When applying it,
recheck the groups, work history, evidence and outstanding exceptions.
Record conflicting requests for review. A failed write rolls back the batch.

## Compatibility and rollback

Older decisions have no application marker. Recognize a prior split by the
observation and the stored split key. If an older merge removed the source
group, keep memberships confirmed by the normalized record and the surviving
group. Flag the missing group for review. The Hub cannot reconstruct deleted
history or infer which new observations belonged to a missing key.

Before upgrading, preserve a consistent copy of the workspace and its evidence.
Older readers may reject the new decision fields and task status. To roll back,
restore the matching workspace with the prior version and reconcile subsequent
changes. Check both IDs, the task deadline, the audit trail and report counts
before resuming work.
