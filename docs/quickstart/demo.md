# Demo

Run `arh demo` from a writable directory after installation. The CLI uses the packaged samples or the sample directory of a source checkout. It normalizes synthetic reports, correlates findings, applies ownership, scores the groups and creates tasks. The supplier statement stays in review.

The demo uses `.arh/demo/appsec_hub.db` and writes `reports/risk-summary.md`. Choose a separate directory if that report already exists. It leaves the main workspace database untouched.

For a fresh workspace with these samples, expect eight active groups, eight tasks, three Critical Now groups and one declaration relation. Repeating the same input reuses the deliveries. A previously modified demo database may have different totals.
