# Ingest download hashing throughput (#538)

Gate 1 ticket **#538** requires **measured download throughput on the Pilot Oracle ARM VM** with and without MD5, and parallel hashing when MD5 adds more than **10%** slowdown.

## Pilot ARM measurement status (blocker)

**Not done in PR #847.** The Cloud Agent environment has no Tailscale/SSH path to the pilot host described in [`docs/adr/0021-aws-prod-terraform-and-ecr.md`](../../docs/adr/0021-aws-prod-terraform-and-ecr.md) and [`CONTEXT.md`](../../CONTEXT.md) (Oracle Cloud ARM VM). Running the benchmark there would require operator access outside this agent; it was not run to avoid deploying, changing the live pilot app, or handling credentials here.

Until an operator records numbers on that VM, this item stays open. **Do not treat any other host (x86 CI, Cloud Agent pods, local laptops) as a substitute.**

## Methodology to use on Pilot ARM (when run)

1. Use the same ingest download path as production: `download_resolved_object` → `HashingWriteThrough` (or a temporary flag to disable MD5 for the “without MD5” column only).
2. Download a **public** object already used in CI samples (size noted in the row), through the pilot org’s configured object storage, to local disk on the ARM VM.
3. Record wall-clock throughput (bytes / elapsed) with and without MD5, 3 runs each; report median.
4. If MD5 adds **>10%** slowdown vs without MD5, keep parallel hashing in `HashingWriteThrough`; otherwise note whether parallel hashing can be revisited.

Append results in a table below with: date (UTC), object key prefix (no tenant names), size, with-MD5 MB/s, without-MD5 MB/s, percent slowdown, parallel hashing on/off.

## Results (Pilot ARM)

| Date | Payload | Without MD5 | With MD5 + SHA-256 | Slowdown | Notes |
| --- | --- | --- | --- | --- | --- |
| _pending_ | — | — | — | — | Awaiting pilot ARM run |