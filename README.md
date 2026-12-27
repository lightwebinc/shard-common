# shard-common

[![CI](https://github.com/lightwebinc/shard-common/actions/workflows/ci.yml/badge.svg)](https://github.com/lightwebinc/shard-common/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lightwebinc/shard-common)](https://github.com/lightwebinc/shard-common/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/lightwebinc/shard-common.svg)](https://pkg.go.dev/github.com/lightwebinc/shard-common)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

> Part of the [**BSV Layered Multicast**](https://github.com/lightwebinc/bsv-multicast) open-source project; see the main repository for the full architecture, design docs, and BRC specifications.

Shared protocol primitives for the BSV transaction sharding pipeline. Imported
by `shard-proxy`, `shard-listener`, `retry-endpoint`, `subtx-generator`,
`shard-manifest`, `teranode-bridge`, `arcade-bridge`, `beef-generator`,
`overlay-bridge`, `interest-relay`, and `multicast-test`.

![The programs of the pipeline import shard-common, the one library that holds their shared wire formats, group addressing, flow numbering and helpers](docs/figures/shared-library.svg)

## Packages

| Package    | Purpose                                                                 |
| ---------- | ----------------------------------------------------------------------- |
| `frame`    | Wire format codec: BRC-12/124/128 frames, BRC-127 announce, BRC-130 fragments, BRC-131 blocks, BRC-132 subtree data, BRC-134 anchor txs, BRC-135 block headers, BRC-139 shard manifest, BRC-142 bundle detection, BRC-148/149 BEEF object frames |
| `bundle`   | BRC-142 coalescing (bundle) frame codec (`Encode`/`Decode`, FrameVer `0x08`, 66-byte header) + `Coalescer` (pack), `Decoalesce` (split), `Rebucketer` (generation re-align). Packs many small txs of one `(group, subtree)` flow into one datagram, the inverse of BRC-130 fragmentation. |
| `objfmt`   | Push/bare object codecs for single-class lanes: `ClassTx` / `ClassSubtree` (BRC-143) / `ClassBlock` (BRC-144) / `ClassBEEF`; BEEF submission + delivery records (BRC-148/149) and the multicast frame wrap. |
| `shard`    | TxID → IPv6 multicast group derivation (consistent-hash); control groups; BRC-148 domain-partitioned object planes (DomainTx/DomainBEEF, TopicID-keyed BEEF-plane derivation) |
| `seqhash`  | XXH64 per-flow HashKey computation                                      |
| `sequence` | Per-shard monotonic counters (`sync/atomic`, zero-alloc)                |
| `pow`      | Stateless block-header proof-of-work gate: one double-SHA256 + big-int compare against the header's claimed target plus a configurable difficulty floor. Permissionless ingress spam filter, deliberately **not** full consensus validation (no chain context). |
| `cache`    | Modular TTL'd KV backend with atomic `SetNX` (create-only). Implementations: `memory`, `arena` (in-memory, one block allocated at start), `redis` (Redis/Valkey/Dragonfly/Cluster), `aerospike` (Community Edition). Shared by `txidset` (tier-2) and the retry-endpoint frame store. See [`docs/cache-backend.md`](docs/cache-backend.md). |
| `txidset`  | Two-tier TxID dedup: tier-1 in-process LRU (zero-alloc hot path) + optional tier-2 `cache.Backend` SETNX; fail-open on backend errors |
| `netjoin`  | IPv6 multicast `Join`/`Leave`: branches `IPV6_JOIN_GROUP` (ASM) and `MCAST_JOIN_SOURCE_GROUP` (SSM, RFC 3678) by source-list presence; token-bucket `Limiter` and `Jitter` helper for cold-start storm protection at scale. Powers the SSM join sites in every receiver. |
| `teewire`  | Loopback tee envelope (24-byte header, magic `TEE1`): carries a mirrored datagram's original source so a co-resident retry-endpoint's per-source cache counters stay truthful when fed over loopback (listener `-retry-tee` → retry `-tee-listen`). Loopback-only trust model; see the package godoc. |
| `teering`  | Shared-memory tee ring (file on `/dev/shm`, one producer, one consumer): carries a proxy's mirrored datagrams to a co-located retry-endpoint without the loopback UDP stack (proxy `-retry-tee-ring` → retry `-tee-ring`). Linux and FreeBSD; see the package godoc for the layout. |
| `bootstrap`| DNS-resolving source-set tracker for SSM `(S,G)` bootstrap lists: fail-closed startup, last-good retention on refresh failures, diff-callback for join/leave plumbing. |
| `manifest` | BRC-139 auto-shard-config consumer: TTL-bounded `Registry` keyed on `(SrcIPv6, InstanceID)` and an `Evaluator` implementing the normative consumer profile (Authoritative quorum, hysteresis, ±1 ShardBits shift bound, manual-pin precedence, divergence telemetry, Successor-block adoption for live re-sharding). Powers proxy and listener auto-config when `-manifest-consumer-enabled` is set. |
| `logging`  | Unified structured-logging entrypoint for every binary: `Init` installs a process-wide `slog` default with the `service.{name,instance.id,version}` identity triple (shared with OTLP metrics) and returns a runtime `*slog.LevelVar`; `LevelHandler` (HTTP `/loglevel`), `InstallSIGHUPToggle`, and a `Throttle` (log-once-then-count) for the data-plane/error log-economy discipline. JSON→stdout, text→stderr. See [`docs/logging.md`](docs/logging.md). |
| `hostinfo` | One-shot host inventory (`Gather` → `host.inventory` log event): OS/kernel, CPU, memory, per-NIC facts incl. **both IPv4 and IPv6** addresses + link speed/driver (Linux sysfs), and the multicast-gating sysctls. Pure-Go (gopsutil); best-effort, never fails startup. |
| `interest` | Topic interest (BRC-223; wire versions 0 and 1, not frozen): a consumer tells its multicast delivery edge, hop by hop through any relays, which overlay topics it wants now. `Receiver` and `Client` do no I/O and read no clock; `ServeReceiver` and `RunClient` bind them to UDP. Version 1 adds a signature on each message and a proof per topic, checked by an `Authorizer` the hop supplies (no cryptography in this package), and evidence of the hosts that want a topic (`ExtEvidence`, reported to `OnEvidence`). Interest stops at the edge. See the package godoc. |
| `tracing`  | Opt-in OpenTelemetry tracer for control-plane flows. `Init` returns a **no-op tracer when sampling ≤ 0 or no OTLP endpoint** (zero cost); otherwise an OTLP/gRPC exporter mirroring the metrics OTLP path. MUST NOT be wired into the packet hot path. |

The `shard` package also exposes the SSM addressing helpers: `SourceMode`
(asm|ssm), `Scope` (site|global), and `Prefix(mode, scope)` which yields
`FF05` (site) or `FF0E` (SSM global) for the registered FF0X::B block and
rejects ASM at global scope per RFC 8815. SSM is (S,G) operation on FF0X::B;
FF3x::B is invalid (RFC 3307 s4.1, RFC 4607 s1).

The `frame.ShardManifest` codec implements BRC-139's SSM,
live-resharding, and BRC-148 domain extensions: `ShardManifestFlagSourceModeSSM`
(bit 3), `ShardManifestFlagSourcesValid` (bit 4), `ShardManifestFlagPilotOnly`
(bit 5), `ShardManifestFlagSuccessorValid` (bit 6),
`ShardManifestFlagDomainsValid` (bit 7),
`SourceCount` at bytes [42:44], the trailing `SourceCount × 16`-byte sources
payload, the 24-byte `SuccessorBlock` carrying
`(GenerationID, ShardBits, Flags, TransitionEpoch)` for in-flight generation
transitions, and the trailing BRC-148 Domains section (up to 15 per-plane
24-byte descriptors, each with an optional per-domain Successor block). See the
[Source-Specific Multicast](https://github.com/lightwebinc/bsv-multicast/blob/main/DESIGN.md#source-specific-multicast-ssm)
and
[Automatic Shard Configuration](https://github.com/lightwebinc/bsv-multicast/blob/main/DESIGN.md#automatic-shard-configuration)
for the system-level designs.

## Documentation

- [Wire Protocol Specification](docs/protocol.md): BRC-124/BRC-128 frame format, legacy BRC-12, BRC-142 coalescing (bundle) frame, BRC-149 BEEF object frame, shard derivation, constants reference
- [Modular Cache Backend](docs/cache-backend.md): the `cache` interface, shipped backends, per-consumer wiring and flags
- [Unified Component Logging](docs/logging.md): the `logging`/`hostinfo`/`tracing` output contract shared by every binary

## Requirements

- Go 1.26.2 or later

## Build

```bash
go build ./...
go test ./...
```

## Releases

Releases and release notes live on [GitHub Releases](https://github.com/lightwebinc/shard-common/releases); there is no CHANGELOG.

## License

Apache 2.0; see [LICENSE](LICENSE).
Third-party notices are in [NOTICE](NOTICE) and [LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY).
