# CycloneDX

Import an existing CycloneDX JSON report and normalize its component references.

```shell
arh ingest file --source cyclonedx --format json --path samples/cyclonedx.json
arh normalize --run latest
```

The import count refers to original vulnerability entries. Each entry keeps its
full `affects` list in source order. A relation resolves by a unique `bom-ref` in
the same document, including the metadata component and nested components.
The normalized observation carries the original relation in `payload.affects`
and its zero-based position in `payload.affects_index`. Different version constraints
are preserved as separate observations. The Hub records the supplied constraints
without evaluating version ranges.

The normalization summary covers every selected entry, including those processed
in earlier runs. The first line counts only newly written observations.

| Counter | Meaning |
|---|---|
| `processed` | Distinct component relations normalized or already stored |
| `duplicates` | Repeated identical relations within an entry |
| `pending` | Unresolved, ambiguous, unsupported or unreadable relations |
| `missing_affects` | Entries with no relations, counted separately |

The first three counts add up to the number of relations in the selected input.
An entry with two valid components, one identical repeat and one unknown reference
reports `processed=2 duplicates=1 pending=1 missing_affects=0`. Services remain
pending. A missing or ambiguous identifier never falls back to a component name.

Inspect `parse_errors` on the raw entry for the affected positions and reasons.
Partial runs keep the usable observations and record a partial audit outcome.
If every entry fails and none was previously processed, normalization exits with
an error. Repeating normalization on the same run preserves existing observations
and their group links.

Older imports may hold only the first component. Missing component metadata cannot
be reconstructed from the remaining references. Review the original document
before importing it again. Existing historical groups are not migrated by this change.
