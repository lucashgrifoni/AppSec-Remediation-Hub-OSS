# Identifiers

The local store uses two ID styles:

- `FG-001` and `TASK-001` are local sequential IDs for finding groups and tasks.
- `RUN-XXXXXXXXXX`, `RAW-XXXXXXXXXX`, `NF-XXXXXXXXXXXXXXXX`, `EX-XXXXXXXXXX`,
  `EV-XXXXXXXXXX`, `AUD-XXXXXXXXXX` and `COR-XXXXXXXXXX` are hash-style IDs used for
  ingestion runs, raw and normalized findings, exceptions, evidence, audit events and
  correlation overrides.

Examples in the docs use `FG-001` and `TASK-001` only where the implementation is
sequential. For exception and evidence commands, copy the concrete ID returned by the
previous command or listed by `arh exceptions list`.
