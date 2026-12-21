# Trace a report through the code

Use the [installation guide](../docs/quickstart/install.md) and the
[Trivy walkthrough](../docs/concepts/scoring.md) in a fresh checkout.
The [CLI](../src/appsec_remediation_hub/interfaces/cli/app.py) delegates
to the [application](../src/appsec_remediation_hub/application/service.py).

- [What determines grouping and priority?](concepts/correlation-and-priority.md)
- [Where do data and credentials go?](architecture/storage-and-integrations.md)
- [What happens when a finding returns?](workflows/evidence-and-closure.md)

Return to the [README](../README.md).
