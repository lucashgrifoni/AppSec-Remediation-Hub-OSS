# Docker

Build the local image from the root of the source checkout.

```sh
docker build -t hub:local .
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp --tmpfs /workspace:uid=65532,gid=65532 hub:local demo
```

The image uses the same Python 3.12 base at build time and runtime. The builder
installs the locked dependencies and bundled samples. The entry point runs as
UID 65532. Use a writable volume at `/workspace` for persistent data. The
temporary directories in this example disappear when the container exits.

Build locally from the verified source. The optional container publication
job is separate from the Python release.
