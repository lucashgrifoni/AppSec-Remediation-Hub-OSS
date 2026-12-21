# Performance

The repository includes a deterministic local benchmark for grouping throughput.

```bash
python scripts/benchmark_50k.py --size 50000
```

The benchmark generates synthetic normalized SCA findings and measures fingerprint generation plus grouping.
Use it as a baseline before changing `domain/correlation.py` or high-volume ingestion paths.

Mutation testing is configured as a manual WSL/Linux gate because `mutmut` does not support native Windows:

```bash
mutmut run
mutmut results
```

The mutation target is the domain layer, with scoring and lifecycle tests as the primary safety net.
