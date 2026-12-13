# Serverless identity swarm

Four enrolled PCs form a private directory over direct connections to their pinned IP addresses. Each PC runs an equal peer process and holds a separate encrypted copy of the accounts, resource ACLs and committed changes. There is no dedicated directory host, DNS lookup, Active Directory, external relay or I2P network in the sign-in path. This is a sign-in for the private resource service. It is independent of the operating system's sign-in screen.

## Sign-in and authorization

Use two independent TOTP authenticators configured for eight digits, a 30-second window and HMAC-SHA-1. Each peer holds one factor's seeds and receives only that factor's code. Two peers hold factor A and two hold factor B. Any three peers include both factors, so any healthy set of three can approve a device-bound sign-in. Each verifier records attempts and one approval per account per window in its own durable state. A wrong pair can consume the correct factor for that window. Wait for both codes to rotate before retrying. [TOTP specification](https://www.rfc-editor.org/rfc/rfc6238)

A resource peer verifies the three ML-DSA-65 approvals, the requesting device and the session's directory revision. It asks a current quorum to evaluate the specific action. Group or user ACLs grant individual actions. Explicit deny takes precedence. A policy change invalidates old sessions. Enrolled devices keep independent TLS identities and users can sign in on any device listed in their account record.

Delegation in this pilot covers enabling and disabling specified accounts. A committed change needs three signed votes. The publishing peer rotates with each revision. A request can originate from any device the manager can sign in on, and returning peers fetch missed signed changes over the same private TLS connections. If the peer selected for the next change is unavailable, further directory changes wait for its return. Sign-in and resource access still work with any healthy three peers at the same committed revision. Peer enrollment, TOTP provisioning and changes to the initial ACL or delegation definitions are offline setup operations in this pilot.

## Encryption and integrity

Connections require TLS 1.3 with X25519MLKEM768, ML-DSA-65 peer authentication and AES-256-GCM. The bootstrap signer signs the software manifest and the initial directory digest and never participates in live operations. It also pins the peer certificates, factor allocations and private endpoints. Keep its key off the PCs. [Hybrid TLS key agreement](https://www.rfc-editor.org/rfc/rfc10024.html) · [ML-DSA standard](https://csrc.nist.gov/pubs/fips/204/final)

Each SQLite replica stores AES-256-GCM ciphertext authenticated to the individual peer and swarm. Keep the local encryption key in a private directory on protected storage. An administrator who obtains both the replica and its key can decrypt that PC's account replica and assigned factor seeds. The peer services use application-level integrity checks. They verify the release files, enrollment, identity and encrypted replica. A running peer that detects an alteration stops voting and serving resources and can report quarantine over authenticated TLS. Other peers periodically challenge each enrolled PC with fresh nonces and compare replica heads. Lost connectivity reports as unreachable or unverified. A behind replica syncs the signed journal before it can participate at the current revision.

The lab assumes the operating system and protected launcher are trusted. A fully compromised OS can lie about local measurements. One peer's previously valid snapshot can be rolled back locally. Access at an old revision is denied once a healthy quorum has advanced or locked for a change. Use independently managed PCs, protected host keys and a hardware-backed integrity design for a stronger trust boundary. Fresh sign-ins and access fail closed below quorum.

## Run the isolated four-PC lab

The lab boots four small Debian Linux kernel guests under QEMU/KVM. Each guest has a private virtual Ethernet interface and persistent disk with its own identity. A loopback-bound multicast Ethernet fabric connects the VMs directly without a router or gateway. The lab shares the host's runtime binaries read-only with guests. Separate serial control sockets are used to set up and verify the fixtures. Prepare a Debian host with QEMU/KVM, BusyBox, cpio, the current kernel and modules, CPython linked to OpenSSL 3.5 or later, the OpenSSL command, and Python's `cryptography` package.

From the repository root, choose a new work directory and a short, private Unix socket directory.

```sh
python3 -B swarm/lab.py lab/swarm/four-pc /tmp/private-swarm-four-pc all
```

The runner boots and provisions four VMs, then tests sign-in, replay, ACLs, delegated account changes, catch-up after a peer outage, hybrid TLS, lack of quorum, and tamper quarantine. It stages synthetic TOTP seeds so the checks can enter codes through the actual guest CLI prompt. The signer fixture directory has restricted permissions and contains private lab material. Share the evidence files separately. The test ends with all four peer programs running.

For separate runs, use `provision` to build a fresh lab and `exercise` to run the checks against its original revision. The user-facing commands are available through `swarm/launch RELEASE TRUSTED_ROOT_KEY PIN --help`. Sign-in prompts for both codes. Resource commands send a request on behalf of that user through a named enrolled peer.

```sh
swarm/launch RELEASE TRUSTED_ROOT_KEY PIN login --node NODE --enrollment ENROLLMENT --member pc1 alice
swarm/launch RELEASE TRUSTED_ROOT_KEY PIN get --node NODE --enrollment ENROLLMENT --member pc1 alice handbook --via pc3
swarm/launch RELEASE TRUSTED_ROOT_KEY PIN audit --node NODE --enrollment ENROLLMENT --member pc1
```

## Security assurance

See the [security review](SECURITY_REVIEW.md) for fixed findings and open production gates. The [deployment runbook](DEPLOYMENT.md) describes the isolated service account, local control socket, credential storage and signed upgrade procedure.

```sh
python3 -B -W error::ResourceWarning -m unittest discover -s swarm -p 'test_*.py'
```
