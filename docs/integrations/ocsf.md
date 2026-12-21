# OCSF

The local export uses a subset of Vulnerability Finding fields. It carries group,
resource and vulnerability references and excludes supplier declarations. A consumer
must check its required schema version, field types and enumerations before use.
Full external schema conformance has not been established.

```bash
arh export findings --format ocsf-json --out exports/findings.ocsf.json
```
