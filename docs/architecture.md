# Architecture

![Inputs pass through interfaces into application use cases. Domain rules govern decisions. Adapters store data and export reports.](assets/architecture.svg)

## Follow a delivery

1. The command line selects a reader. The reader preserves the source identity
   and separates scanner payloads from normalized findings.
2. Application use cases group records, request a priority decision and
   route work. Domain records and policies depend on the Python standard library.
3. Storage adapters save tasks, evidence references and audit events in SQLite.
   The optional API reads a workspace. It cannot update tasks.
4. Reviewers validate evidence for the current target and cycle. A confirmed
   recurrence opens a successor. An incomplete observation cannot prove closure.

## Data leaving the workspace

A report is a local file. A GitHub preview is local as well. Review it before
enabling issue creation. Enrichment can send identifiers to an external service.
Treat both exports and evidence paths as sensitive. See [issue previews](operations/github-issues.md)
and [the API boundary](operations/api.md).

[Ports and composition](adr/0009-application-ports.md) · [Domain records](adr/0010-domain-records.md) · [Editable diagram](assets/architecture.excalidraw)
