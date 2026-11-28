# Foreground managed create-new execution

The Linux SDK source composes one approved, noninteractive preserve-mode
create-new action for a managed pair with a CommonPresent predecessor and
one absent peer. The default-off `experimental-linux-managed-create-new`
feature selects it alongside the managed-sync and checked-public-apply
features. The action page kind 257 stays review-only. The SDK adds no CLI
command, deletion, replacement, restart continuation or baseline write.
[Review contract](signed-sync-recreate-export.md) ·
[Read-only preparation](managed-recreate-preparation.md)

## Independently administered admission

`assembly::linux::managed_sync::activation::execute_managed_create_new`
consumes the opaque, non-cloneable `ManagedCreateNewRegistration`
before reading the candidate `ManagedCreateNewArtifacts` or performing
any SDK observation. It uses the caller-provided scratch slice for bounded
work. A trusted host constructs the registration with
`ManagedCreateNewRegistration::from_fresh_host_selection` from its
independently administered selection. That selection already binds the
acknowledged profile, original slot, literal Current pin, approved action
and child, exact H and A digest pins, native and qualification pins,
and live revocation and deadline. Candidate artifacts arrive separately.

The host must consume or permanently retire the exact allocation when
it registers the attempt, including before any effect. If restart is
possible, the host retains that decision independently of both the
marker and the segment, including uncertainty that leaves no bytes.
Previously matched bytes, a pristine origin, a successful past
acknowledgement and a reopened marker each lack live authority. No SDK
serializer or reissue API supplies this one-call authority. Deployment
must enforce the host's access and persistence assumptions.
[Current and qualification contracts](managed-current-and-parent-qualification.md)

## Held effects

1. Read the separately protected ordinary child qualification before
   taking the managed parent lock. Keep original profile SH, parent EX
   and selected slot EX in that order. Pin the fixed parent qualification
   record under the original profile lease. The original parent holds the fixed Current selector, original
   history and ordered subject roots. Authenticate and match the exact
   policy, historical predecessor, review and private attempt, measure the
   survivor through its read-only view, require target absence and recheck
   all original roles. Finish read-only history custody checks before
   consuming the prepared scope.
2. Match the separate parent and ordinary child qualification claims to
   the independently selected scope and measure the held running executable.
   Both qualifications use the same independently selected Current attestor
   with separate purpose, record, evidence and native profile checks.
   Check parent substrate and child eligibility independently. The parent
   predicate uses ARM64
   Ubuntu Linux `6.8.0-147-generic` and the whole writable ext4 root
   mounted from `/dev/vda1`, with exact `rw,relatime` mount options,
   one shared propagation field and
   `rw,discard,errors=remount-ro,commit=30` superblock options. Check the
   original parent, profile, history, selector, qualification, slot, segment
   and live-root holders for the same selected native device,
   ordinary and unique mount IDs, boot, and mount and user namespaces.
   Include the marker once created. Alias, role substitution or unexpected
   physical changes refuse.
3. Consume one prepared scope into the only marker creation attempt.
   Preflight exact origin through physical EOF and the absent fixed
   `activation.claim` under the held slot. The native adapter creates
   exclusively, allows bounded positive-progress writes of the 496
   canonical bytes, synchronizes the file and original slot directory,
   then rereads the literal through physical EOF on the original inode
   through its read-only holder. It rechecks original inventory, custody
   and live admission before acknowledgement. Once submitted, definitive
   EEXIST classifies as occupied. Other submitted create errors are
   uncertain. Neither outcome supplies a writer. A failed or uncertain
   effect preserves the surviving bytes and retires the invocation.
   [Claim wire](managed-activation-claim.md)
4. Consume the original acknowledgement into one original managed
   segment writer. The writer opens only an exact selected 432-byte
   origin with physical EOF, requires a `SyncAll` barrier and has two
   closed phases for append. Each window binds exact kind, start head
   and extent, exclusive end and matched claim commitment. Platform
   checks original custody and exact native phase before allowing writes
   and synchronization under the live managed guard. Positive writes
   advance contiguous progress. One allowance of 16 interrupted writes
   spans each complete frame even across positive progress. A separate
   bounded allowance spans each bounded read through its EOF probe.
   Guard release precedes independent semantic read-back, exact EOF and
   cursor confirmation. A started failure retires this writer. There is
   no truncate, repair or reopen-to-resume operation.
5. Append and confirm kind 27. The native control independently rereads
   the original segment and joins its literal selected boundary with the
   same writer's fresh held intent. Only the resulting scoped child gate
   can authorize the one actual private child job creation. Before every
   bounded child effect, the native gate rereads the original literal
   origin and intent through EOF and requires the same accepted cut.
   It checks the original roles and exact locked child-job name and
   identity as applicable before either effect mutex. Ordinary child
   effects take parent revocation before child grant, take the final
   trusted clock sample after the last blocking acquisition while both
   guards are held, and release the child first. Managed ledger operations
   sample time through an active parent guard without reacquiring it.
   Child issuance, claim, qualification, runtime observation, and owner,
   stage and intent bindings feed their actual samples into the same parent
   high-water state. Parent refusal retires the child after its clock update,
   and earlier child failure retains its original cause. Settlement can still
   classify an effect already submitted. Time checks use the intersected
   verified windows, UTC high-water and original finite monotonic deadline.
6. Keep the child job, original publication, owner and Plan pins, receipt
   and journal held through the checked child closeout callback. The callback
   lends the actual original v2 receipt bytes and identifies the checked owner
   and kind-7 intent and kind-18 terminal heads. Match these held facts and
   use the original managed writer to append kind 28 after the exact kind-27
   predecessor. A detached child result or replayed journal value cannot
   furnish that custody. Report managed success after semantic read-back
   and exact EOF. The successful `ManagedCreateNew` contains the checked
   child, acknowledged claim commitment and confirmed kind-27 and kind-28
   boundaries. A `ManagedCreateNewError::Closeout` preserves the completed
   child with its exact detached receipt, terminal head and last confirmed
   managed intent. A child refusal retains its typed ordinary result,
   including known or uncertain publication. If the native creation
   returned and locked the actual child job, its identity remains
   available in the refusal even after custody retires. Ambiguous or
   unconfirmed creation supplies no inferred job identity. Unknown
   publication or incomplete closeout requires reconciliation.

The writer uses the registered kind-45 origin and kind-27 and kind-28
payloads without new journal discriminants. The 1,149-byte ceiling and
historical matcher remain independently scoped. Historical agreement between
two ledgers alone establishes no same-invocation child provenance after
restart. A successor assessment and eventual baseline update still need
fresh complete paired observations and separate authorization.
[Historical records](managed-action-records.md) ·
[Successor assessment](sync-successor-assessment.md)

## Verification

| Obligation | Exact source-defined scope |
| --- | --- |
| P-085 | Existing finite ordering model with an independently durable issuer and truthful held observations assumed. |
| P-086 through P-088 | Existing private claim, prepared origin and historical payload oracles. Historical native fixture uses synthetic child values. |
| P-089 | Actual managed writer on a scripted segment from the independent 432-byte origin, exact 906- and 1,149-byte boundaries and full frozen chain, separate admission windows, barrier order and guard release before read-back. |
| P-090 and P-091 | Exact Current canonical selection and independently signed parent qualification specimens. These test byte and cryptographic agreement. |

Ordinary fault controls exercise pre-append or admission refusal, partial
progress, barriers, interruption budgets and independent semantic read-back
on a scripted segment. Three SDK controls cover wrong independent host
confirmation, absent ordinary enrollment before profile open, and exact
nanosecond intersection of the qualification windows. Separate guard
controls cover expiry while waiting for the child lock, rollback between
child and parent samples, rollback hidden by apparent recovery, and sticky
retirement while preserving the original child failure. At `dabb9cd`, the
isolated Linux lane passed all 40 selected cases: 20 CLI, 10 journal and
10 platform, with zero skips or failures. Its 103 source fingerprints matched
Git and the post-run capture. The feature matrix, all-features strict Clippy
and isolated-feature strict Clippy passed. These are unit and component
results; retain the separately captured formal records at their own revisions.
[Exact component cohort](https://github.com/replicraft/ExaCopy/actions/runs/46198268492/artifacts/15284967900)
[Journal inventory](../../crates/storage/exacopy-journal/verification/obligations.toml) ·
[SDK inventory](../../apps/exacopy-cli/verification/obligations.toml)

The separately verified `dabb9cd` formal archive records each P-089, P-090
and P-091 selector as one passing Rust test. All 56 registered Rust selectors
passed. The cohort contains 71 passing records, 97 passing Miri checks and
the two existing P-020 and P-083 Kani failures. The earlier `d16c8cf` archive
retains P-089's pass and the P-090/P-091 compilation failures before test
attendance. These byte oracles establish neither host retirement nor native
effect qualification.
[Corrected formal archive](https://github.com/replicraft/ExaCopy/actions/runs/46198268492/artifacts/15285568674) ·
[First integrated formal archive](https://github.com/replicraft/ExaCopy/actions/runs/46196873040/artifacts/15284713251)

The first integrated `d16c8cf` Linux run stopped before executing the new
SDK controls: one journal delegation selected an inherent method instead
of its guarded trait, and four native error conversions did not compile.
The default Linux and macOS suites passed, including all ten portable
managed-writer controls. The existing held-ext4 component also passed its
literal closeout and parent-refusal cases under synthetic authority.
The adapter repairs preserve the original guards and error causes. Their
new-feature compilation and selected controls passed in the subsequent
`dabb9cd` cohort above.
[Initial native evidence](https://github.com/replicraft/ExaCopy/actions/runs/46196873040/artifacts/15283954385) ·
[Held-ext4 component](https://github.com/replicraft/ExaCopy/actions/runs/46196873150)

Linux x86-64 CI can run the byte oracles and ineligible-profile refusals.
Positive native execution requires the exact selected ARM64 image and root
mount, independent operational enrollment and issuer, and a reviewed
eligible-profile campaign covering the actual entrypoint and effects.
The campaign must attend original holder identity, marker creation and
barrier failures, read-back refusal, replay attempts, expired guard waits,
incumbent preservation, uncertain rename and typed child success with
managed closeout failure. Applied source and tests, native component runs,
composed native success, process interruption and power-loss qualification
are distinct evidence. This source-defined scope supplies no positive
eligible-profile, process-crash or power-loss result.
