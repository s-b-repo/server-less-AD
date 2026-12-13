# Swarm security review

Review scope covers the Linux swarm peer, client, signed launcher, encrypted replica, quorum decisions and deployment. The Windows AD integration is a separate implementation. The strengthened swarm remains a pilot until the production gates below are verified.

## Findings and repairs

| Severity | Finding | Repair |
| --- | --- | --- |
| High | A publishing peer could reuse a valid manager ticket to propose a different in-scope account change. | The originating device now signs the exact proposal and ticket body. Approvers check the signature, actor, target, action and base revision before voting. |
| High | Credentials and control functions were available only through the same filesystem principal as the peer's private material. This made end-user deployment unsafe. | A local Unix control socket separates the user CLI from the key-owning service. The service binds sessions to Linux UID and user name. The CLI checks the service's kernel-reported UID before sending codes. |
| High | The original launcher passed the mutable release TLS configuration to OpenSSL before the second integrity check. | The launcher first verifies the pinned release with a clean OpenSSL configuration. It starts the runtime with a sealed in-memory copy of the verified settings. |
| High | Distinct peer certificates could contain the same key, undermining the quorum's assumed independence. | Enrollment requires distinct public keys, subjects and private source addresses. Each connection must present the certificate pinned to its source address. |
| High | A partial change could lock votes, then stall when the login ticket expired. | Two matching durable approval signatures let peers resume that exact change. With one locked vote, the other three peers can still issue a fresh ticket for reauthorizing the same operation. |
| Medium | OTP limits reset each window, permitting continuous guessing attempts. | Failed factor checks now accumulate across windows and trigger a cooldown. Per-window account and device limits remain in force. |
| Medium | SQLite contention could be treated as tampering. Symlinks and special files could also interfere with integrity checks. | A transient SQLite lock yields a retryable failure. The protected file loader rejects unexpected file types, symbolic links and oversized inputs. |
| Medium | An updated release pin changed the effective swarm ID, breaking access to the existing replica and signed journal. | The signed enrollment stays fixed while the administrator promotes a new independently signed release pin. A backed-up replica can be exported through SQLite's consistent snapshot API as authenticated ciphertext. [SQLite backup API](https://www.sqlite.org/backup.html) |

## Production gates

| Gate | Required evidence |
| --- | --- |
| Phishing-resistant access | Require a verifier-bound cryptographic authenticator for privileged use and for deployments with phishing-resistance requirements. Two manually entered OTPs both prove possession and can be relayed. Treat this release as a two-OTP service without a production authentication assurance claim. [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/) |
| Independent trust and monotonic recovery | Demonstrate protected key storage, independently enforced identity and software measurements, and rollback-resistant counters on each production PC. A restored, correctly encrypted snapshot can still be valid under the same key. Restoring enough old replicas can also restore replay and voting state. A policy and measured-boot verifier need their own trust anchors and approved reference values. [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334.html) |
| Credential and membership lifecycle | Test rotation and emergency revocation of peer certificates, the release signer, both OTP factors and compromised devices. Current peer membership and factor assignments are anchored at enrollment. Changing the voter set or the enrolled seeds safely requires a controlled re-enrollment into a new realm. |
| Directory operations | Test a recovery procedure for a failed scheduled publisher. Current sign-ins can still use any consistent healthy quorum. Adding accounts, changing ACL definitions and delegating management outside enable and disable operations are offline enrollment functions in this implementation. |
| Operational assurance | Qualify the systemd unit and TPM credentials on the target image. Exercise backup recovery, host loss, disk exhaustion, power loss, clock faults and WAN partitions with independent physical devices. Establish monitored resource limits and audit retention before deployment. The availability tests here use four VMs on one physical host. |

The fault model assumes at most one faulty voter and independent control of the four signing keys. The integrity reports are app-level checks over pinned authenticated TLS. Local service compromise, a compromised operating system and rollback of a quorum remain outside that guarantee.

See the [deployment runbook](DEPLOYMENT.md) for service separation, release promotion and recovery boundaries.
