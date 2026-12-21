# Threat model

The Hub runs on a workstation controlled by the operator. Trust the selected
workspace and installed software. Treat scanner files, supplier declarations
and imported evidence as untrusted. An approved issuer and a fresh result
are separate questions.

## Assets and boundaries

| Boundary | Possible failure | Control and residual risk |
| --- | --- | --- |
| Report to reader | Malformed or incomplete records distort counts | Readers validate structure and preserve source references. Review errors and incomplete observations before drawing conclusions. |
| Secret report to storage | Sensitive data crosses into local files | The Gitleaks adapter selects metadata. Other readers can retain free text. Sanitize inputs and restrict access to the workspace. |
| Policy to scorer | A customized rule changes priority silently | Inspect the score and SSVC explanation, retain the policy revision and control write access to local YAML files. |
| Task to closure | Old evidence appears to validate a new cycle | The Hub checks binding and validation for the current task. Reviewers still assess whether the result demonstrates a fix. |
| SQLite to API | A caller reads findings or internal paths | API data routes require an explicit credential and a ready workspace. The API opens SQLite read-only. Use a local interface, rotate credentials, and restrict operating system access. |
| Workspace to external service | Enrichment or issue creation discloses metadata | These actions require operator selection. Preview issue payloads and use credentials scoped to the intended repository. |
| Release to workstation | A substituted package changes results | Check the signed tag and hashes against a trusted maintainer key. Keep the working directory and interpreter isolated. |

## Limits

The local operator controls the underlying files and can change them.
Audit records cannot establish integrity against an administrator of that
machine. A supplied identity is not independent proof of who performed a
review. Keep protected backups and separate reviewer records where required.

The Hub does not scan targets, host a shared tenant service, or apply code
changes. See the [security policy](SECURITY.md) for reporting and handling.
