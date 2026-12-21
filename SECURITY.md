# Security policy

## Supported release

Security fixes target the latest tagged public release. Earlier versions
are historical. Upgrade the application and back up its workspace together.

## Report a vulnerability privately

Use [Report a vulnerability](https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS/security/advisories/new).
If that form is unavailable, contact the [maintainer](https://github.com/lucashgrifoni)
to arrange a private channel before sharing details. Do not post vulnerability
details to a public issue or pull request.

Include the affected version, environment, impact, and a minimal reproduction
using synthetic data. Exclude credentials, private repositories, customer
reports and personal data. The maintainer will review the report, confirm
its scope and coordinate a fix and disclosure with the reporter. Credit is
optional. Run research only on systems and data you are authorized to use.

## Operating boundaries

The Hub runs locally. Use a dedicated workspace with restricted access.
The database, evidence paths, issue previews and reports can contain
sensitive metadata. The Gitleaks reader handles selected fields specially.
Other formats can preserve confidential information in free text.
Sanitize inputs before importing or sharing them. The Hub does not set
a retention period for your files.

Keep the optional API on a trusted local interface. Set `ARH_API_TOKEN` in
the service environment. Missing credentials in configuration prevent
access to data routes. The health endpoint remains available. Enrichment
and writing GitHub issues are opt-in operations. Review the target,
payload and privileges before enabling them.

## Release verification

A signed Git tag records the SHA-256 digests of the distribution files
and checksum manifest. Check the signer's key through an independent
trusted source before relying on a tag. The release includes a CycloneDX
runtime inventory. See the [verification procedure](docs/releases/v1.0.0.md).
A build, scanner result or inventory covers only the inputs it checked.

See also the [threat model](THREAT_MODEL.md) and the [API guide](docs/operations/api.md).
