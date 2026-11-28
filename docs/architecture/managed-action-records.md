# Historical managed action records

The journal crate defines private version-1.0 payloads for one selected
managed create-new action. Required features are zero. Kinds 27 and 28
retain their existing common V1 envelope allocations. Neither record is
a workflow root or a live permission.

Kind 27 has a 127-byte fixed prefix followed by a raw basename of 1–255
bytes, for a total of 128–382 bytes. The prefix contains version and
features, the full claim commitment, survivor side, Linux device/inode,
stream length, content and required-metadata digests, and a u16 name
length. Scalars are little endian. The stream ceiling is 64 MiB; an
empty stream must carry the BLAKE3 empty-stream digest. The independently
selected subject fixes the source-present/create-new interpretation.

Kind 28 has exactly 151 bytes: version and features, one recorded
committed status, owner and v2 receipt commitments, a u16 receipt extent,
and the child's kind-7 and kind-18 heads. The receipt extent is 1–694
bytes, and the terminal sequence must be three after the intent sequence.
These are recorded values. Actual receipt validation is separate. The
transfer owner's maximum-name receipt control checks that its wrapper
ceiling still agrees with this private dialect.

## Bounded historical matching

The only accepted sequence is the exact selected 432-byte kind-45 origin
at sequence one, then kind 27 at sequence two, then kind 28 at sequence
three. The origin may end the slice, as may a matching intent. An intent
requires the actual separately supplied claim bytes and a complete
independently selected claim and survivor. Every shared origin/claim
field and the prepared head and extent must agree before the recorded
claim commitment can match. A kind-28 record can additionally be compared
with independently checked child values.

The maximum accepted slice is 1,149 bytes. Each successor has a bounded
payload, and a wrong known kind gets a zero payload allowance. Extra
bytes refuse. Errors retain the last fully checked prefix separately
from their cause; that diagnostic is no successful cut or EOF evidence.
An origin-only result says nothing about a separate claim's occupancy.
Ordinary readers still refuse kind 45. Generic durable-resume helpers
cannot consume this private sequence.

The default-off combined Linux SDK exposes
`inspect_managed_action_history`. It requires the acknowledged profile,
independent origin and native slot selection, exact physical extent and
bounded ceiling. Original profile SH, parent EX and slot EX remain held.
The SDK compares actual role projections, reads into a private fixed
buffer through native EOF, then parses and completes native postflight.
It retains both diagnostics if replay and postflight refuse. A native
read failure never supplies a parsed prefix from partially filled bytes.
The existing preparation API still requires exactly 432 bytes and
refuses a segment containing successors.

This reader compares caller-selected historical expectations. It neither
reads a claim file nor authenticates the activation artifacts themselves,
requires a currently unexpired approval, or verifies another journal.
Matching child values across ledgers cannot establish that the child
arose from this managed intent. The scoped native EOF observation proves
no durability, current selector or lasting custody.

## Evidence and execution boundary

P-088 selects one independent golden chain. Five other ordinary Rust
controls challenge malformed fields, cuts, ordering, foreign claims,
selected child values and structural ceilings. The combined native
fixture defines read-only SDK cases with synthetic child record values,
exact retained segment identity and bytes, no claim creation, and the
432-byte preparation refusal. All six ordinary Rust controls passed on
Linux, macOS and Windows at `7e5f689`. Its strict Linux check rejected the
large combined diagnostic variant. `20d4d6d` boxes only that optional
retained replay error; all three strict Clippy jobs passed afterward.
[Ordinary controls and retained failure](https://github.com/replicraft/ExaCopy/actions/runs/46180372617) ·
[Strict correction](https://github.com/replicraft/ExaCopy/actions/runs/46181856812)

The separate native combined-feature fixture passed at `20d4d6d`, with
five exact wire tests, the complete selected native case, all 20 selected
source hashes matching, 16 verified process drains and owned scratch
confirmed absent. These cases use synthetic child record facts.
[Native historical reader result](https://github.com/replicraft/ExaCopy/actions/runs/46181856864)

P-088's exact Rust selector passed at `7e5f689`, with one golden test and
354 other journal tests filtered out. All 53 selected Rust transcripts
matched the pinned nextest invocation. The cohort recorded 68 passes,
the two existing Kani failures and 97 passing Miri checks. P-088 covers
the selected literal codec and logical boundaries, without native or
issuer credit.
[Exact formal record](https://github.com/replicraft/ExaCopy/actions/runs/46180372617)

Live use still needs independently current admission, qualified ordinary
authority, a durable one-use claim, same-held append and independently
confirmed kind 27 before mkdir, and causal closeout from the same child.
No live issuer, mutation or restart recovery is supplied here.
[Preparation](managed-recreate-preparation.md) ·
[Claim](managed-activation-claim.md) ·
[Execution prerequisites](signed-sync-recreate-execution.md)
