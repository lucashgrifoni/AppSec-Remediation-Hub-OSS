# ADR 0006 · Versioned package grouping

The same dependency can appear under a tool-specific component category or an
ecosystem name. Conversely two ecosystems can use identical package names.
Use the existing locked `packageurl-python` implementation at the adapter boundary
to parse ecosystem-specific coordinates. Its MIT license is declared in its
distribution. It was previously present through development tooling.
Declaring the runtime dependency avoids maintaining a competing parser.

Keep the original Package URL on the observation. Use normalized coordinates
in a versioned `sca-v2` group key. Preserve old keys for stored observations,
including manual decisions. Preview key changes before considering migration.
The preview cannot recover component data absent from old imports.
Do not transfer evidence or exceptions merely because a key matches.

The existing SQLite schema can retain both generations. Use a matching
workspace snapshot when reverting to the earlier correlation policy.
