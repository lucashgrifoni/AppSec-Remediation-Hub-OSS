# Finding Group

A finding group is the remediation unit. Deterministic fingerprints group equivalent findings across tools when they point to the same vulnerable dependency, secret or code weakness.

Analysts can persist manual correlation decisions:

```bash
arh groups merge FG-001 FG-002 --reason "same patch window"
arh correlate
arh groups split FG-001 --finding NF-1A2B3C4D5E6F7890 --reason "different exploitability"
arh correlate
```

Merge and split decisions are stored as correlation overrides and are applied on the next
`arh correlate` run. The reason is required so the override remains auditable.

Choose the surviving group first. Regroup active work before attaching evidence,
starting work or requesting an exception. The Hub checks again when applying the
decision. If the state has changed, review the reason in `arh audit list` and
submit a new decision only after reconciling the work.

The group list shows current groups. Look up either original ID with
`arh groups show`. A merged source points to its successor in `payload.merged_into`.
A duplicate open task is marked `superseded`. The remaining task keeps the
earlier deadline. A split moves only the named observation to a separate group.
Rerun routing, scoring and task creation after regrouping. See
[manual regrouping and rollback](../adr/0008-manual-regrouping.md) before upgrading.

## Dependency identity

For new CycloneDX and Trivy observations the group key uses the same asset,
declared scope, issue and canonical Package URL. It includes the package type,
namespace, version, qualifiers and subpath. The original value stays on the
observation. A component category such as `library` cannot identify an ecosystem.

Missing, malformed or conflicting coordinates use a source-specific fallback
and carry an identity review reason. A fallback is not evidence of cross-tool
equivalence. Different observations of the same dependency can share a task
without losing their original report links.

Run `arh groups identity-preview` on an existing workspace to see proposed
key changes, splits, merges, review items and affected work. The command
does not apply the changes. Review uncertain matches and manual overrides
before any reassignment. Older groups keep their recorded keys and may remain
separate from new arrivals until explicitly reconciled.
