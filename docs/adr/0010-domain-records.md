# ADR 0010. Validate domain records with the Python standard library

## Context

After [application ports](0009-application-ports.md), importing the scoring
rules still loaded Pydantic. A copy with field updates could skip the checks
that ran when creating a task. The repository stores JSON for each entity.
Changing the record implementation must preserve the meaning of existing
valid records, including nested scores and decision histories.

## Decision

Use keyword-only dataclasses for domain entities, value objects, assessments
and report inputs. The shared record code in `domain/model.py` reads the
field shapes the Hub uses. Each record owns its business rules. Construction,
replacement and assignment check the complete candidate before applying it.
Changing a list or dictionary in place does not invoke attribute assignment.
Use a validated copy when changing fields that participate in a rule.

The application still verifies the evidence, subject and cycle before closing
a task. The entity's priority check alone cannot establish that evidence is valid.
Storage stays in the repository adapter. The API and settings keep their own
Pydantic contracts. Wrapping the old domain models would still require a
framework to run the rules. Duplicating all entities in the storage layer would
introduce a second schema to maintain.

## Compatibility

- Existing Hub operations keep `model_copy(update=...)`, `model_dump`,
  `model_dump_json`, `model_validate` and `model_validate_json` for the
  record shapes used here. There is no general Pydantic compatibility layer.
- Python callers should construct records with named fields and catch
  `DomainValidationError` from `appsec_remediation_hub.domain.model` for rule
  violations. Missing or unexpected constructor arguments raise `TypeError`.
  Use a normal constructor with valid inputs in place of `model_construct`.
- Preserve enum values, nested records, calendar dates, UTC timestamps ending
  in `Z` and explicit offsets. Use JSON numbers for scores and counts.
  Incorrect field types, including boolean scores, can now fail on read.
  Keep a copy of the original input and review rejected records at the source.
- A report comparison selects the coverage, groups, tasks and population
  sections from a full report. The input report can contain other sections.

## Verification and rollback

Run the [isolated suites](../operations/validation.md) from source and from
the installed wheel. Compare both builds against separate copies of the same
synthetic workspace. Check report formats, issue previews, exports, CLI help
and OpenAPI, allowing only the planned version metadata change.

This change requires no SQLite migration. Before an upgrade, back up the
workspace. To roll back across versions, restore the previous build, its
dependencies and the matching database together. See the earlier
[task state changes](0008-manual-regrouping.md).
