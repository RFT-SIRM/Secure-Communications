# Linux TPM 2.0 NV Counter Prototype

## Status

**Experimental transport and simulator test only.** This component is not a production anti-rollback provider and is not connected to PersistentMlsClient, MLS message processing, profile rotation, or restore. It does not change the default profile-opening path.

The implementation is available only on Linux behind the optional Cargo feature tpm2-tss-linux. It uses TSS-ESAPI 7.7.0 and requires the system TSS2 libraries at build and runtime. Windows TBS and macOS have no backend in this prototype.

## What is implemented

The code has two distinct layers:

1. The generic MonotonicCounter protocol performs read, expected-generation comparison, exactly one increment command, and authenticated read-back. It never automatically retries an increment. It distinguishes an increment rejected without change, a verified one-step advance, a mismatch, generation exhaustion, and an OutcomeUnknown state when read-back is unavailable.
2. LinuxTpm2NvCounter attaches through a caller-supplied TCTI to an already-provisioned NV index. It reads the public area and full TPM Name before allowing the counter to be used.

The transport rejects an index unless it is all of the following:

- an NV counter, not ordinary writable NV storage;
- identified by a SHA-256 TPM Name matching the caller's independently pinned value;
- exactly eight data bytes;
- initialized, with TPMA_NV_WRITTEN set;
- configured for index-authenticated reads and writes;
- synchronous, with TPMA_NV_ORDERLY clear;
- not read-locked or write-locked;
- not writable through owner, platform, or policy authorization paths checked by the adapter.

The implementation never calls NV_DefineSpace, NV_UndefineSpace, or first-increment initialization. A missing, uninitialized, changed, or wrongly configured index is an error. It must not be repaired automatically.

## Critical trust boundary

An NV Name is a hash of the NV public area. It identifies the public parameters of the index; it does **not** identify the physical TPM that supplied that Name.

This prototype does not verify an Endorsement Key certificate, TPM quote, TPM manufacturer identity, or remote attestation. The caller must independently authenticate the TPM endpoint and bind its identity and the pinned NV Name to the profile. A TCTI endpoint supplied by an environment variable is for development/testing only. Successful TCTI connection and Name matching are not proof that the endpoint is the expected physical TPM.

The index authorization value must be generated and protected independently. It must not be written to the profile database or backup. A single authorized writer must own the counter for the entire profile transition. The TSS context serializes commands made through one Context object, but does not serialize other processes or other TPM clients. A TPM NV counter is not a compare-and-swap register.

If a second authorized writer can increment the counter between the pre-read and NV_Increment, the observed result can represent another writer's operation. A generation mismatch must therefore fail closed. Cross-process writer exclusion and profile-journal ownership are prerequisites, not properties supplied by this transport.

## Ambiguous command outcomes

A TPM command may execute even when the response is lost. After a transport error, the generic protocol reads the counter back once:

- expected + 1: the one-step generation is observable; with the required exclusive-writer invariant, this resolves the lost response;
- expected: the increment was not observed; the caller must re-check its durable journal and lock before deciding whether a new attempt is safe;
- any other value: the operation is inconsistent or another writer has advanced the counter; the profile must not continue as Ready;
- read-back unavailable: the result is OutcomeUnknown. The caller must keep the profile unavailable and must not blindly retry.

The lower-level TPM command is still a non-transactional hardware operation. The generic protocol does not by itself make a multi-step database/anchor transition crash-atomic.

## NV index provisioning for the simulator

Provisioning is deliberately outside application startup. The CI job provisions an isolated software TPM counter before invoking the Rust test. For a manually managed development TPM, the public attributes must be reviewed and provisioned under an explicit administrative procedure. Do not copy simulator handles, authorization values, or Names into a real profile.

The test index uses SHA-256, eight bytes, the counter index type, index-authenticated read and write, and synchronous NV persistence. The first NV_Increment marks a newly defined counter as written; the application refuses an index whose WRITTEN bit is still clear. The CI integration then saves the generation and Name, deletes and recreates the same NV public area, performs its first increment, and verifies that the Name is unchanged and the new counter value is greater than the previous value on that same simulator TPM.

### Same-TPM counter deletion and recreation

TCG TPM Library Part 1, Revision 01.83 (January 25, 2024), section 37.2.6.3, specifies that the first increment of a newly defined NV counter with a given Name must produce a value greater than any value previously held by a counter with that Name over the lifetime of that TPM. TCG Note 4 explicitly says that a counter with a particular Name cannot be rolled back by deleting it and redefining it. Note 6 describes the high-water/phantom-counter mechanism used to preserve the maximum value of deleted counters. See the [published TCG specification, page 229](https://trustedcomputinggroup.org/wp-content/uploads/TPM-2.0-1.83-Part-1-Architecture.pdf#page=263).

Therefore, deleting and redefining the same NV public area on the same conforming TPM is not, by itself, a same-Name rollback. The first increment after recreation advances beyond the prior high-water mark. The client must still treat a missing index as unavailable and must never provision it automatically. If an administrator externally recreates it, the observed generation will be ahead of the profile journal; the client must enter RecoveryRequired unless an authorized recovery procedure can reconcile the exact transition. It must not treat a newer counter value as proof that an old database is current.

This lifetime guarantee is scoped to the same physical TPM. A replacement TPM can expose an NV index with the same public Name but have an unrelated counter history. The TPM Name does not attest physical device identity. A hardware replacement, changed TPM endpoint, loss of the independently pinned TPM identity, or an unverified reset/reprovisioning event therefore requires the separate TPM identity/re-enrollment procedure. Do not silently attach a profile to a different TPM merely because the NV Name matches.

The transport deliberately does not reject TPMA_NV_CLEAR_STCLEAR. Section 37.2.6.3 of TCG Rev. 1.83 says this attribute has no effect on a Counter NV Index and may be SET or CLEAR; an earlier general paragraph in the same revision says it cannot be SET for a counter. Because these statements are inconsistent, this adapter does not impose its own acceptance rule or normalize the bit and leaves the TPM to validate the public area. The strict profile instead requires TPMA_NV_ORDERLY CLEAR, because only that provides immediate NV persistence on each increment.

## References

- TSS-ESAPI 7.7.0, [Context NV commands](https://docs.rs/tss-esapi/7.7.0/tss_esapi/struct.Context.html), [NvPublic](https://docs.rs/tss-esapi/7.7.0/tss_esapi/structures/struct.NvPublic.html), and [NvAuth](https://docs.rs/tss-esapi/7.7.0/tss_esapi/interface_types/resource_handles/enum.NvAuth.html).
- Trusted Computing Group, [TPM 2.0 Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/).
- swtpm, [socket interface and TCTI examples](https://github.com/stefanberger/swtpm/wiki/Using-the-Intel-TSS-with-swtpm).

## Test coverage and limitations

The swtpm integration job checks:

- attachment to a pre-provisioned counter;
- rejection of a mismatched pinned NV Name;
- exact one-step NV_Increment;
- read-back through the original context;
- read-back through a second TSS context;
- deletion/redefinition of the same NV index with the same Name and the TCG-required higher first value.

The generic fake-transport tests separately cover rejected commands, lost responses, read-back failure, unexpected jumps, mismatch before increment, acknowledged-but-not-advanced responses, and generation overflow.

swtpm verifies the TSS command path and adapter logic. It does not establish physical hardware conformance to the TCG lifetime counter guarantee, NV endurance, physical TPM identity, realistic command latency, firmware behavior, vTPM isolation, or production performance. Those require testing on the supported TPM implementations before any deployment or security claim.

No Linux TPM transport result is currently part of the published v0.2.0 release. No backup, restore, profile-key rotation, or per-MLS-state integration is implemented here.
