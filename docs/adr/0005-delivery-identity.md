# ADR 0005 · Delivery identity and local writes

The same file can reach an operator twice or be produced by two measurements.
A content digest alone cannot distinguish those cases. Keep producer identity,
scope, declared observation time and file digest alongside the original run.
Existing JSON rows retain their IDs and remain readable with missing metadata.
Do not infer observation times from file names or ingestion times.

Each ingestion, normalization or correlation command owns a short transaction
including its audit entry. SQLite serializes competing writers before the
delivery check. A failed write rolls the operation back. A rejected input is
recorded with its quarantine reason and remains inspectable. A client uncertain
about the result can retry an identified delivery with the same bytes and time.
Content parsing occurs outside the writer lock.

Before reverting a workspace containing new JSON fields, restore the matching
database snapshot and reconcile subsequent deliveries. The older strict models
cannot be assumed to accept added fields.
