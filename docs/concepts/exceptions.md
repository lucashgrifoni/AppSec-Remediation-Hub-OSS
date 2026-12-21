# Exceptions

Use `arh exceptions request` with an active group, a requester, a reason, a decision type and a future `--expires` value. Prefer a timestamp with an explicit UTC offset. The CLI interprets a date without an offset as midnight UTC.

The request stores the group fingerprint and recurrence count. Approval checks the group, owner, subject, cycle and deadline again. Use the returned ID with `arh exceptions approve`. The approver must differ from the requester after trimming and case folding. Critical Now and deferred mitigation require a nonblank compensating control. The local names are declarations by the operator.

Risk acceptance puts the group on hold. Other exception types retain the existing work state. A fix requires task evidence and validation. An exception cannot stand in for that review.

At the exact deadline an approval ceases to count as active. Run `arh exceptions reconcile` to expire recorded decisions and restore eligible held work. Reconciliation preserves a group already closed independently. Repeating the operation leaves the task count and recurrence counter unchanged.
