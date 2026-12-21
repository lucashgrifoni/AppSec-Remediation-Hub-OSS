# CI

On pull requests and pushes to `main`, CI checks formatting, types, tests,
dependency advisories and secrets. The package job builds a source archive
and wheel, installs the locked dependencies, runs the demo twice and checks
the container without network access.

The Windows and Ubuntu jobs run `python -B teste/run_suite.py --ci` after
installing the locked toolchain. The runner compares test inputs before
collection. Coverage includes branches and has an 80 percent minimum.

## Distribution

A version tag starts a read-only build. The job checks the version and
rebuilds the source archive and wheel. Both package hashes must match
the annotated tag. The maintainer verifies the tag signature separately
and checks all four downloaded files. See the [verification guide](../releases/v1.0.0.md).

Optional container publishing and transparency services require a separate
manual dispatch on a public version tag. Their availability depends on the
actual release assets. Documentation deployment uses GitHub Pages.
External coverage export requires a maintainer opt-in.
