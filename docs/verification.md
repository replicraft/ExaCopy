# Verification

[Engineering standards](engineering/standards.md) binds EES-1 and
EVS-1 to reviewed revisions. EVS-1 is the assurance authority. Each
work package identifies its requirements, invariants, acceptance cases,
assumptions and owners before enabling new safety-relevant behavior.

| Implemented owner | Obligations and reproduction |
| --- | --- |
| CLI command admission | [Obligations](../apps/exacopy-cli/verification/obligations.toml), [dispatcher](../apps/exacopy-cli/verification/check.sh), [separate native campaign](../apps/exacopy-cli/verification/remote/README.md) |
| Core model | [Manifest](../crates/foundation/exacopy-model/verification/obligations.toml), [dispatcher](../crates/foundation/exacopy-model/verification/check.sh), [foundation evidence](foundation.md) |
| Core | [Manifest](../crates/foundation/exacopy-core/verification/obligations.toml), [dispatcher](../crates/foundation/exacopy-core/verification/check.sh) |
| Endpoint | [Obligations](../crates/interfaces/exacopy-endpoint/verification/obligations.toml), [dispatcher](../crates/interfaces/exacopy-endpoint/verification/check.sh) |
| Diff | [Manifest](../crates/engines/exacopy-diff/verification/obligations.toml), [dispatcher](../crates/engines/exacopy-diff/verification/check.sh) |
| Manifest | [Obligations](../crates/formats/exacopy-manifest/verification/obligations.toml), [dispatcher](../crates/formats/exacopy-manifest/verification/check.sh) |
| Plan | [Obligations](../crates/formats/exacopy-plan/verification/obligations.toml), [dispatcher](../crates/formats/exacopy-plan/verification/check.sh) |
| Platform | [Obligations](../crates/platform/exacopy-platform/verification/obligations.toml), [dispatcher](../crates/platform/exacopy-platform/verification/check.sh) |
| Journal | [Obligations](../crates/storage/exacopy-journal/verification/obligations.toml), [dispatcher](../crates/storage/exacopy-journal/verification/check.sh) |
| Transfer | [Obligations](../crates/engines/exacopy-transfer/verification/obligations.toml), [dispatcher](../crates/engines/exacopy-transfer/verification/check.sh) |
| Foreground managed recreate | [Exact byte oracles, compositional checks and open native qualification](architecture/managed-action-execution.md#verification) |
| WireGuard | [Obligations](../crates/net/exacopy-wireguard/verification/obligations.toml), [dispatcher](../crates/net/exacopy-wireguard/verification/check.sh) |

The [verification owner inventory](../specs/verification/owners.toml) declares
each owner and its minimum gate kinds. Add an owner there when its first
crate-local ledger and dispatcher land. The workspace policy check requires
the registered packages, ledgers, dispatchers and declared gate kinds.
The crate-local ledgers own individual obligations and their linked inputs.

The same inventory registers native fixtures separately. A native fixture
manifest binds the owning package, target, profile, exact test selectors,
runner, controls, workflow and result filename. The protected-slot manifest
is under `crates/platform/exacopy-platform/verification/protected_slot/`.
The [sync preview manifest](../apps/exacopy-cli/verification/sync_preview/fixture.toml)
links command cases to its owned runner and Rust unit cases to exact
selectors in their workspace packages. Workspace validation checks the
declarations and their source paths. Native results require the
corresponding execution and retained evidence.

The [`3861acc` hosted sync run](https://github.com/replicraft/ExaCopy/actions/runs/45873691370)
passed all 12 command cases, nine platform cases and one transfer case on
its owned Linux x64 tmpfs fixture. Independent review matched the source,
lockfile, fixture inventory and retained digests, confirmed unchanged input
trees, and verified removal of the fixture and private build. This is
single-subject, no-history preview evidence. Ext4 casefold, persistent
baselines and sync mutation remain outside that result.

The [`9ce3dce` protected-slot run](https://github.com/replicraft/ExaCopy/actions/runs/45876406930)
passed six ordinary observations and the same-device bind-mount refusal
under the separate `linux-hosted-root-setup-unprivileged-observer-v1`
profile. Independent review verified the exact source and helper, distinct
private mount namespace, observer UID/GID 1001 with empty supplementary
groups, all five capability sets zero, and no-new-privileges. The same
service invocation preserved the covered inode and sentinels after unmount,
and confirmed fixture and service cleanup.

At `99fdf66`, the [original user-namespace run](https://github.com/replicraft/ExaCopy/actions/runs/45924705332)
again passed all six ordinary selectors and verified fixture cleanup.
The bind-mount case remained blocked because `unshare` could not write
`/proc/self/uid_map`. The fixture returned exit 77 and retained that
blocked result. The [separate hosted root-setup run](https://github.com/replicraft/ExaCopy/actions/runs/45924705308)
at the same revision passed its observation qualification. Neither
profile authorizes protected replacement, retirement or reclamation.

Keep proofs, extraction, models, harnesses and obligation ownership in
`<crate>/verification/`. Root tooling [captures](../tools/record_evidence.py)
and validates scoped results. Preserve the original log and minimized
counterexample when a check fails.

Kani links may name an owner-relative runner beneath their `verification/`
directory. The recorder and validator check the same plain owned path and
exact command. An omitted runner preserves the existing owner dispatcher.
Every declared obligation remains required even when its runner is separate.
The [grant clock evidence](../crates/foundation/exacopy-model/verification/GRANT_TIME.md)
records the timeout that required isolating P-083 from the unchanged range gate.

Rust and Kani links may select package-declared Cargo features in the owning
ledger. A nonempty Kani selection passes the exact feature list with
`--no-default-features` to its dispatcher and records the same ordered list
in the evidence profile. Successful selected dispatchers emit exactly one
`EXACOPY_EVS_KANI_PROFILE_V1 --no-default-features --features LIST` line after
their harness checks. The recorder and validator bind that line, the exact
command and the profile. Missing, wrong, duplicated or oversized lines refuse
credit. LF, CRLF and exact unterminated EOF are accepted. Ordinary long log
lines are drained with bounded storage, and embedded markers are ignored.
The acknowledgement scan hashes that same log stream through physical EOF;
the complete stream must match the record's artifact digest. Empty Kani
selections preserve their existing command and profile. Credit
still requires the pinned source, tool, complete raw log and harness results.

Rust evidence requires the pinned nextest 0.9.151 terminal report for one
pass of the exact selected package and test. The recorder and importer use
the same frozen 77-case grammar corpus, including the supported slow-test
form. They reject contradictory statuses, missing or extra attendance,
duplicate sessions, truncated reports and arbitrary nonempty output. Parsing
and hashing share one held stream, bounded to 4 KiB per physical line and
16 MiB per log. Read failures preserve the original process status and raw
log and block credit. This validates the recorded transcript and its source
bindings; it does not independently attest the tool's execution.

The [P-071 Linux reservation fixture](architecture/remote-witnessed-closeout.md#p-071-linux-native-reservation)
is an adapter test selected on a Linux filesystem that supplies the needed
native primitives. Its result belongs to that recorded fixture profile.

A theorem covers its pinned source, statement, assumptions and trusted
computing base. TLC and Kani results are bounded by the actual model and
harness. Record native adapter tests, process-crash runs and hardware
power-loss qualification as separate evidence. Record toolchain, source and
lockfile revision, command, platform and feature profile, inputs, oracle,
exit status and artifact digests. A required unavailable or failed gate
blocks the claim it supports.

Use the [local adapter](local-adapter.md) and [verified
staging](verified-staging.md) to trace platform results. The [CI
workflows](../.github/workflows/) show the configured automation. Each run's
retained output establishes what actually executed.
