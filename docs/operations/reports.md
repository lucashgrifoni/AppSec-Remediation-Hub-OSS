# Report populations and comparisons

`arh report risk --format json --out reports/current.json` reads a consistent local snapshot. The format accepts `json`, `csv` and `markdown`, ignoring case and outer whitespace. An unsupported format returns 2 before writing the output. A successful write returns 0. Group order is descending score, then ascending group ID.

| Format | Contents |
| --- | --- |
| JSON | Groups, tasks, exception history, active approvals, gaps, declaration relations and coverage. `population` assigns each work group to exactly one bucket. |
| CSV | One row per work group. The columns are `group_id`, `priority`, `score`, `owner`, `title`, `status` and `population`. Empty owner fields remain visible. Spreadsheet-sensitive prefixes are escaped. |
| Markdown | Active workload and open task counts, a ranked table and counts for nonempty review categories. |

The active bucket includes new, triage, open, in-progress and reopened work. Closed, awaiting validation, accepted risk and inconsistent states have separate buckets. A missing owner or task is a gap within the active population. The effective exception set depends on the evaluation time.

## Compare two saved reports

```shell
arh report compare --before reports/before.json --after reports/after.json --out reports/movement.json
```

Keep the original JSON files. Both reports must describe the same workspace history and scoped input streams. A conflict, missing observation metadata, unresolved raw records, changed group identity or reversed chronology blocks the comparison. Check `comparable` and `blockers` even when writing succeeded.

The output separates active stock at the two cuts, entries, validated closures, recurring groups, ownership transfers, other exits and other returns. A closure requires a recorded validated task for the corresponding cycle. These counts describe changes visible between the snapshots. Intermediate transitions can be missed. Use the audit log for event-by-event reconstruction. `risk_reduction` remains null, including when workloads are comparable.
