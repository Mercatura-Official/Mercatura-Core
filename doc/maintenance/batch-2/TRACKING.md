# Mercatura Maintenance Batch 2 tracking register

Core intake was `v1.0.5` at `3835e1f4d03a1f825861183f5b5997d78d8bc2e1`, matching the existing `forgejo/v1.0.5` ref. SDK intake was `v1.0.1` at `7ce6054b846e4a542de5496feac797845a8d7fcf`, matching the existing `origin/v1.0.1` ref. The SDK branch had no upstream configured. Neither checkout had tracked modifications or staged changes. Core had pre-existing untracked and ignored files. The intake snapshots include both categories in both repositories.

The scope follows the owner’s Batch 2 authorization and the recovered M1-A consolidated report and detail sections for BP-011 through BP-038. M1-A compared Core `a2e485bfa85c621a9dbace3e6a587544ac3fafdd`. Batch 2 inspected the corresponding current paths. The owner’s Batch 2 authorization includes BP-038 in the initial scope and BP-029 in the conditional scope. Batch 1’s wallet maturity, ordered outputs and history pagination commits remain in the baseline. The earlier qualification reports remain in their original directories.

| Candidate | Scope | Current path and qualification |
| --- | --- | --- |
| BP-001 | Existing inventory deduplication | Native duplicate inventory functional test and network unit suites |
| BP-002 | Existing receive backpressure | Socket and network suites, PQ connection and native select coverage |
| BP-003 | Existing paused-send timeout | Network timeout and PQ transport suites |
| BP-004 | Existing wide file positions | Flat-file, wide undo position and historical compatibility checks |
| BP-005 | Existing compact-block witness mutation handling | Compact-block and witness-resource qualification |
| BP-006 | Existing TRUC reorg behavior | TRUC policy and reorg qualification |
| BP-007 | Existing onion permissions | Onion and permission checks |
| BP-008 | Existing script CPU safeguard | Script and validation regression |
| BP-009 | Existing disk log-rate control | Logging and storage regression |
| BP-010 | Existing script correction | Script and validation regression |
| BP-011 | Existing script-check lifetime | Script and validation regression including sanitizer |
| BP-012 | Initial descriptor-key durability | Wallet batch, descriptor key insertion, encrypted persistence, recovery and PSBT |
| BP-013 | Existing block/undo flush ordering | Block, undo, prune and snapshot flush failure injections |
| BP-014 | Initial wallet dump reliability | Standalone dump, limited output, overwrite protection and encrypted mixed-wallet restore |
| BP-015 | Investigation only, completed in Batch 1 | Preserve entry-level pagination and track deep traversal separately |
| BP-016 | Initial pruned startup | Pruned stale-fork startup guard and disk fixture, reorg and storage qualification |
| BP-017 | Existing chainstate compaction | Chainstate write, compaction, UTXO and emission qualification |
| BP-018 | Existing private-broadcast proxy preservation | Transport, proxy and private-broadcast regression |
| BP-019 | Owner-approved private-broadcast admission | 512 entries and 32 MiB accounted queue |
| BP-020 | Existing literal notification substitution | Native notification regression |
| BP-021 | Existing 32-bit memory option caps | Source invariant, applicable unit and platform qualification |
| BP-022 | Initial Darwin pipe selection | CMake target selection, Linux symbol and macOS cross-object inspection |
| BP-023 | Investigation only, ZeroMQ | Optional native and pinned dependency build assessment |
| BP-024 | Deferred relay backlog | Outside Batch 2 |
| BP-025 | Owner-approved private-broadcast retry history | 32 attempts with explicit exhaustion and resubmission |
| BP-026 | Initial peer connection limits | Maximum 2,000 automatic peers, startup and descriptor budget |
| BP-027 | Initial RFC 9637 IPv6 classification | Prefix boundaries, addrman disk reload and network RPC |
| BP-028 | Initial Tor proxy help and examples | Scoped and unscoped parser, onion overrides and PQ transport |
| BP-029 | Owner-approved mining template options | Startup, next-height templates, IPC validation and serialized-byte boundaries |
| BP-030 | Deferred parallel prevout prefetch | Outside Batch 2 |
| BP-031 | Owner-approved private-broadcast retry eligibility | Enqueue, in-flight, completion and acknowledgement state |
| BP-032 | Initial private-broadcast peer isolation | Same-address tests, explicit disconnection and PQ teardown |
| BP-033 | Owner-approved Libevent security correction | Signed 2.1.13-stable, runtime and distribution linkage gates |
| BP-034 | Investigation only, SQLite | Core workflow remains inapplicable, externally WAL-converted SDK databases remain conditionally exposed |
| BP-035 | Owner-approved select exceptions | Explicit nonblocking connect readiness and platform qualification |
| BP-036 | Owner-approved index commit durability | Durable coins ancestry, reorganization, pruning locks and crash recovery |
| BP-037 | Deferred witness allocation | Outside Batch 2 |
| BP-038 | Initial NAT-PMP fallback parser | Full 16-bit parse, genuine fallback, PCP success and mapping-disabled regtest |

The Batch 1-Q qualification exceptions remain three Qt/mining failures, one inherited unit skip, twelve off-regtest functional variants, and native macOS ARM64 qualification. Historical replay requires approved read-only inputs. Batch 2’s per-command outcomes and exact source associations belong in the qualification report.
