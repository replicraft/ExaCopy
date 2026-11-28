# Managed action history fixed bytes

`history.hex` is one exact 1149-byte 45→27→28 history. The literal
origin is the prior independently generated kind-45 frame. The intent
uses sequence 2, the exact separately selected `claim.hex` digest, the
right source, a nontrivial Linux device and inode, an empty unnamed
stream and a 255-byte raw name ending in ff. The final record uses
sequence 3 and a 694-byte wrapper observation. Its separately supplied
child head sequences are 17 and 20.

The fixed-data oracle formed the inputs independently of Rust. It checked
its CRC32C and empty BLAKE3 against known answers, its frame hash against
the previously frozen kind-45 frame, and its derive-key operation against
the previously frozen managed claim digest. The intent head begins
`b0e9daa2` and the final head begins `8f6b3b35`. Decoded history SHA-256
is `54d86a2f94ff5a214ecd0a57b2b2a56c95d4e9ca570fd22637353bd2e6627e0c`.

The Rust controls separately construct typed expectations, verify each
literal valid cut and every other truncation, and rebuild the common
envelopes around semantic changes. A foreign claim that independently
matches its own supplied bytes still fails the join with the selected
origin. Child record fields remain historical data and do not prove
that a detached child was produced by the managed action.

These fixtures assert byte semantics only. A logical slice end supplies
no native EOF, custody, one-use spend, current authority, or barrier.
