# Managed Current and parent qualification V1

The experimental [foreground managed SDK](managed-action-execution.md)
uses two private Linux records. The native layer holds their fixed names
and original descriptors. The SDK matches exact bytes against independently
selected facts. Both headers begin with an eight-byte ASCII magic, u8 major
and minor 1 and 0, and a little-endian u16 required-feature mask of zero.
Fixed-width integers are little-endian. A native object contains u32 device
major, u32 device minor and u64 nonzero inode. A timestamp contains i64 Unix
seconds and u32 normalized nanoseconds. Identifiers, keys and digests retain
their owner's exact bytes. Unknown versions, features and suffixes refuse.

## Current selector

The original parent EX lease covers the selected fixed `managed.current`
name. The native reader checks the independently selected object and exact
extent, reads through physical EOF and retains original-role custody. The
SDK obtains selected policy and owner data from the acknowledged profile,
role projections from the held pair and slot, and exact origin from the
original segment. It also requires independently chosen review, attempt,
activation and trust selections. It reconstructs the body, compares every
byte and requires the independent nonzero BLAKE3 derive-key commitment over
the complete body with context `ExaCopy Linux managed current selector v1`.

| Half-open byte range | Fields in order |
| --- | --- |
| 0–12 | Header with magic `EXMAC001` |
| 12–164 | Policy selection ID, u64 revision, policy digest, owner profile and key, canonical profile path digest, actual profile object |
| 164–284 | u32 effective UID and GID, cooperation enrollment, boot UUID, mount and user namespace objects, u64 ordinary and unique mount IDs, parent locator and actual parent object |
| 284–396 | Left then right endpoint ID, root locator, actual root object and u64 byte ceiling |
| 396–786 | u16 predecessor root reference extent, canonical 340-byte prepared origin payload, u64 sequence, exact origin head digest and u64 extent |
| 786–850 | Review parent, ordinary public Plan, source view and measurement identifiers |
| 850–946 | Attestor ID, approver key, attestor key and preselected activation ID |
| 946–996 | Review observation and expiry, approval start and exclusive end, survivor side (0 left, 1 right), conflict (0 deletion against unchanged, 1 edit against deletion) |
| 996–end | Exact left and right root, subject, action slot, child job and child stage components, in that order. Each carries a nonzero u8 byte length and its exact raw bytes. |

Extent is 1,008 through 2,532 bytes. The matcher cross-checks the exact
sequence-one 432-byte origin and its independently expected head and extent.
It verifies canonical strong and distinct approver and attestor keys, checks
their separation from the owner key and compares the approval interval with
the review interval. The selected activation ID is fixed before signing.
The digest can enter H, then G, E and signed A, followed by the claim and two
successors. Downstream artifact commitments, including the parent and child
qualification records, are absent from Current. The matched projection has
no clock observation, native custody, grant or definition of currentness.
Currentness is a trusted host selection held and rechecked in the original
native scope.

## Parent qualification

The original profile SH lease protects the selected direct
`managed-parent.qualification` name. The native layer holds the selected
single-link private record and rechecks it under that same lease. The SDK
requires 520 bytes. Parent and ordinary child qualification both use the
same independently selected attestor ID and strong canonical key bound by
Current. The attestor differs from the owner and approver. Parent and child
use separate signing purposes, record pins, evidence and native profile
checks. The SDK
selects the full envelope digest, reviewed evidence manifest, deployment
commitment, exact image, actual selector object, raw device and validity
window independently of the envelope.

| Half-open byte range | Fields in order |
| --- | --- |
| 0–12 | Header with magic `EXMPQ001` |
| 12–44 | Attestor ID and owner profile |
| 44–156 | Current digest, allocation ID, enrollment ID, policy digest and pair ID |
| 156–204 | Prepared head digest, u64 extent and u64 sequence |
| 204–208 | u16 profile tag 1 and u16 complete coverage `0x000f` |
| 208–280 | u64 main-image extent, image digest and deployed-code closure commitment |
| 280–400 | Boot UUID, mount and user namespace objects, u64 ordinary and unique mount IDs, u64 raw device, parent object, profile object and actual selector object |
| 400–432 | Reviewed evidence manifest digest |
| 432–456 | Inclusive start and exclusive end timestamps |
| 456–520 | Ed25519 signature |

The rebuild checks the image extent against 512 MiB, compares the selected
device with the Linux encoding of Current's parent major and minor, and
requires the selected profile and selector objects on that device. The
nonempty window is contained in the Current approval window. The verifier
compares the literal canonical body, then the nonzero independently selected
full-envelope BLAKE3 derive-key commitment with context
`ExaCopy Linux managed parent qualification record v1`. Strict Ed25519
checks the exact 456-byte body prefixed by
`ExaCopy/linux-managed-parent-qualification/v1\0` with one NUL.

The complete coverage mask requires independently reviewed evidence for the
original selector, slot and origin custody, the file and slot-directory claim
barriers with original read-back, the kind-27 barrier and confirmation before
child admission, and the kind-28 barrier and confirmation from the same held
child. The coverage mask and digest do not establish that a campaign ran.
The actual parent native profile, running-image measurement and live admission
must each pass. Ordinary child qualification is an independent conjunct. Its
successful verification cannot qualify the parent custody or effects.
[Ordinary qualification](local-public-apply-qualification.md)

## Evidence

P-090 selects the independent Current body and digest specimen. P-091 selects
the independent parent envelope, purpose signature, exact matched body and
window. The other source-defined controls exercise raw component boundaries,
re-pinned substitutions, wrong signing purpose, changed independent evidence
pins, partial or unknown coverage, and a signed raw-device disagreement.
These fixtures use synthetic inputs. Their presence supplies no execution
result, operational enrolment or positive native qualification.
