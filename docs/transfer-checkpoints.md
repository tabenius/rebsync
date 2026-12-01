# Exact transfer intent and verified prefix

This is a portable local receiving API for independently authorized
destinations. It is not a network protocol, automatic evacuation executor,
encrypted representation, durable lease, or signed acknowledgement service.

An [intent](../contracts/transfer-intent.v1.schema.json) binds a session,
destination and domain (each an opaque 32-hex ID), exact recipe ID,
representation SHA-256 and size. The caller supplies the authorized
destination and domain independently. The intent ID is SHA-256 of ASCII
rbq.transfer-intent.v1 followed by NUL, then session, destination, domain
as 32 ASCII hex each, recipe ID and representation digest as 64 ASCII
hex each, and size as u64 big endian. JSON whitespace is not identity.

For an exact raw representation, the receiver accepts chunks specified
in the recipe only after verifying length and SHA-256, using atomic CAS
publication and verified readback. Chunks may arrive in any order.
Transport fragments smaller than recipe chunks require separate bounded
staging and authenticated framing; never pass unverified partial data
to the CAS. Chunks already locally verified can be reused within the
authorized domain. No arbitrary raw object key is accepted.

A [prefix checkpoint](../contracts/transfer-prefix.v1.schema.json) binds
the intent ID, contiguous recipe chunk count, byte length, digest of
the prefix and a complete flag. Its ID is SHA-256 of ASCII
rbq.transfer-prefix.v1 + NUL, 64 ASCII intent ID hex, chunk count and byte
length u64 BE, 64 ASCII prefix digest hex and 1 byte complete (0/1).
The receiver recomputes the prefix by reading exact original bytes in
order; later chunks do not fill earlier gaps. A complete prefix also
verifies the entire representation digest and size. Checkpoint
validation must re-read the actual destination or use a properly
authenticated, freshness-bound witness. A supplied hash or signed
claim does not establish that the receiver still holds data.
No application or semantic completeness is inferred. Empty content
has an empty recipe and can have a complete zero-byte prefix.

A caller can retain the checkpoint descriptor and sign an existing
substrate receipt of event Checkpoint with subject = intent ID,
evidence = prefix checkpoint ID. The signer and destination binding
must be independently enrolled; signing, key lifecycle, persistence and
external witnessing are intentionally not implicit. Transfer intent and
checkpoint are private metadata. Do not send plaintext private bytes to
an untrusted store; a future sealed representation is required there.

After complete verification the recipe may be published through the
existing RecipeStore, with separate owner-root and retention decisions.
Until lease and retained-root contracts are implemented, no shared
chunk deletion is allowed. Checkpoints credit exact representation
prefixes, not semantic usability; an evacuation planner can count a
unit as useful only after required dependencies and fidelity verify.
