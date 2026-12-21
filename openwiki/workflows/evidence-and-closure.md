# Evidence and closure

Start with the [workflow](../../docs/concepts/evidence.md). The
[application service](../../src/appsec_remediation_hub/application/service.py)
checks evidence against the task and observation cycle. Review stale or
incomplete evidence before attempting validation. A new observation of
a previously closed finding can create a successor task. The previous
task stays available for audit.

Review [remediation cycles](../../docs/adr/0007-remediation-cycles.md)
or return to the [quickstart](../quickstart.md).
