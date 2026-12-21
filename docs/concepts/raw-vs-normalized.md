# Raw vs Normalized

Raw findings preserve scanner payloads after secret redaction. Normalized findings project those payloads into a stable AppSec model for correlation, scoring and reporting.

## Deliveries and observation time

```shell
arh ingest file --source cyclonedx --format json --path samples/cyclonedx.json \
  --scope sample/main --producer-run build-42 --observed-at 2025-02-01T10:00:00Z
arh normalize --run latest
arh correlate
```

Choose a stable scope for the same product and release line. Use a different
producer run for each measurement. Observation time comes from the producer,
includes a time zone and cannot be in the future. Import time is tracked separately.
The operator is responsible for the provenance of these values.

Replaying the same source, format, scope, producer run, time and file bytes
returns the original run ID. A different time or file with the same delivery
identity records a conflict. Its rows stay out of the work queue. When replaying
an earlier import, pass the returned ID to `arh normalize --run` because
`latest` selects the most recently created import.

Recalculation alone never reopens a group. Automatic recurrence requires an
identified baseline, a known closing time and a later observation of the same
finding from a comparable scope and source. Missing or historical context keeps
the group closed and records the group in the correlation audit's `review` list.
Absence in a new report never closes an item.
