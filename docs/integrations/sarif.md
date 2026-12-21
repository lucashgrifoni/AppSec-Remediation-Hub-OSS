# SARIF

```bash
arh ingest file --source semgrep --format sarif --path samples/semgrep.sarif
arh ingest file --source codeql --format sarif --path samples/codeql.sarif
```

Supply a stable `--scope` or an explicit product repository. New records use producer,
driver, product, rule, file and named partial fingerprints for continuity. The same
unique occurrence can move to a new line. Multiple matches in a delivery or insufficient
context keep records separate for review. The group stores location history, including a
flag for reported suppression. Imported suppression has no effect on the decision.
