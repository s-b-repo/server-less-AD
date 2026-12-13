# Private passwordless peers

Users replace their account password with **two independent 8-digit TOTP codes** from two authenticators. An enrolled device submits both codes for the current 30-second window over authenticated private TCP. Failed attempts carry no progress forward. Each processed code is consumed, even when its partner is wrong. The verifier caps attempts at three per account and fifteen per enrolled device per window. A successful sign-in opens a five-minute, device-bound session that can be used across enrolled resource peers.

A signed policy pins each private IP endpoint and certificate fingerprint. The protocol has no dependency on public DNS, a public CA, a cloud account or an I2P router. Each account has a designated verifier to keep code consumption and session revocation consistent. A systemd socket can start a verifier or resource process on demand. The process exits after its idle interval and the host retains the listening socket and the sealed database.

## How access works

- **Transport.** Peers connect directly over RFC 1918 IPv4, IPv6 unique local addresses or loopback. Both endpoints require TLS 1.3 with `X25519MLKEM768`, ML-DSA-65 peer signatures and `TLS_AES_256_GCM_SHA384`. [TLS algorithm registry](https://www.iana.org/assignments/tls-parameters)
- **Authorization.** An offline-signed policy maps users to enrolled devices, groups, and a verifier. Each resource has one owning peer and per-action ACLs. Explicit denies take precedence. Every access request requires the owner to check its ACL and the verifier to confirm the session, original device and same policy revision. An offline verifier, missing grant, stale policy or revoked session causes access to fail closed.
- **Tamper detection.** A trusted launcher checks the signed release and expected manifest hash before loading code. Running peers recheck the release, policy, local identity files and sealed state before serving requests and every five seconds while idle. The state seal detects unauthorized edits. The accepted policy revision detects policy rollback. The sample file is served only when its digest matches the signed policy. A running peer exits with status 3 on a detected integrity failure.
- **Trust boundary.** The offline signing key, trusted launcher, public key and deployment pin, host OS, and local state seal key must be protected. The local seal detects database edits. Restoring a previously valid database under the same policy can roll back state. Detecting that rollback or complete host takeover requires an external integrity anchor. Encrypt peer storage and backups to protect TOTP seeds and device private keys. Use an authenticated, in-person process to provision or recover both seeds. [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)

## Run a three-peer pilot

Use Linux with CPython 3.13 or newer linked to OpenSSL 3.5 or newer, and the OpenSSL 3.5+ CLI. The example uses three loopback ports on one host. For a private network, use an address reachable from the other enrolled peers. A Windows endpoint can use a compatible Linux sidecar or a WSL environment with private connectivity to the peers.

### 1. Sign and verify the release

For a local pilot, run these commands from the repository root. The signer should run offline for a real deployment. Distribute `root-public.pem`, the pinned manifest hash, and the trusted copy of `launch` through a trusted channel. Keep the signing key off all serving and client peers. Install the trusted launcher, public key and release in locations protected from the peer service account.

```sh
umask 077
RELEASE="$PWD"
LAB="$PWD/lab"
mkdir -p "$LAB/signer" "$LAB/trust"
cp launch "$LAB/trust/launch"

openssl genpkey -algorithm ML-DSA-65 -out "$LAB/signer/root-private.pem"
openssl pkey -in "$LAB/signer/root-private.pem" -pubout -out "$LAB/trust/root-public.pem"
sha256sum transport.py ad_ldap.py directory.py peer.py tls.cnf > release.sha256
openssl pkeyutl -sign -rawin -inkey "$LAB/signer/root-private.pem" \
  -in release.sha256 -out release.sha256.sig
PIN=$(sha256sum release.sha256 | cut -d ' ' -f 1)

run() {
  "$LAB/trust/launch" "$RELEASE" "$LAB/trust/root-public.pem" "$PIN" "$@"
}
run --help
```

If any release file changes, review the change, sign the new manifest, distribute its new pin, and restart the peers.

### 2. Enroll nodes and sign the directory policy

Generate each identity on its own host when deploying across machines. The single-host pilot uses distinct private TCP endpoints. Share the three `peer.json` records with the signer through a trusted channel. Private files stay on their source peers.

```sh
run init --node "$LAB/verifier" --ip 127.0.0.1 --port 9443
run init --node "$LAB/device" --ip 127.0.0.1 --port 9444
run init --node "$LAB/owner" --ip 127.0.0.1 --port 9445

printf 'This handbook is available to the staff group.\n' > "$LAB/owner/resources/handbook"

run draft-policy --verifier "$LAB/verifier/peer.json" --device "$LAB/device/peer.json" \
  --owner "$LAB/owner/peer.json" --file "$LAB/owner/resources/handbook" > "$LAB/policy.json"
openssl pkeyutl -sign -rawin -inkey "$LAB/signer/root-private.pem" \
  -in "$LAB/policy.json" -out "$LAB/policy.json.sig"

run verify --node "$LAB/verifier" --policy "$LAB/policy.json"
run enroll --node "$LAB/verifier" --policy "$LAB/policy.json" alice
```

Add seed A and seed B to two separate authenticator devices. Configure each for **8 digits**, **30 seconds** and **HMAC-SHA-1**, the interoperable TOTP variant used by this pilot. Use authenticators that support those settings. The pending enrollment expires after 15 minutes. Only the signed policy's enrolled device can activate it.

The ACL in the draft grants staff the `read` action on `handbook`. To add users or ACLs, edit `policy.json`, increment `revision`, set a future `expires` Unix timestamp within 24 hours, and sign it again. Start or restart peers using identical policy bytes and signature. A new revision invalidates previous sessions. For a separate local state seal key, use `--state-key /absolute/private/path` consistently beginning at `init`. Protect the key separately from the database.

### 3. Sign in and read a protected resource

Start the verifier and resource owner in separate terminals, or background them for the single-host pilot. Wait for both to report their private listeners.

```sh
run serve --node "$LAB/verifier" --policy "$LAB/policy.json" &
run serve --node "$LAB/owner" --policy "$LAB/policy.json" &
```

Run the following on the user device. The client opens and verifies the TLS connection before prompting for codes. Wait for the next code rotation after activation because activation consumed that pair.

```sh
run activate --node "$LAB/device" --policy "$LAB/policy.json" alice
run login --node "$LAB/device" --policy "$LAB/policy.json" alice

run get --node "$LAB/device" --policy "$LAB/policy.json" alice handbook
run check --node "$LAB/device" --policy "$LAB/policy.json" alice handbook write
run logout --node "$LAB/device" --policy "$LAB/policy.json" alice
```

The `get` command prints the handbook. The `write` authorization check is denied. On the verifier, `revoke ... alice` ends every active session for Alice and `disable ... alice` also removes her seeds. The operator can recover an account by verifying the user in person, revoking or changing compromised devices in signed policy, and using `enroll` to issue fresh seeds for both authenticators. No account password or password reset endpoint is involved.

### Verify the implementation

```sh
python3 -B -W error::ResourceWarning -m unittest -v
```

The tests cover the RFC TOTP vector, enrollment, failed-pair replay, concurrent redemption, rate limits, session binding and revocation, ACLs, tamper detection, startup signature checks, and a real OpenSSL mutual TLS handshake with classical fallback rejected. The suite checks the private-IP restriction and cross-peer ACL logic. Use the pilot to validate your private network, authenticator timing and deployment settings.

## Start peers only on demand

The [systemd templates](deploy/systemd/) keep one listening socket per verifier or resource instance. systemd starts the worker on the first connection. The worker exits after 60 seconds without work. Peers authenticate the expected socket address against the signed policy and preserve sessions, throttling and replay history across worker starts. An enrolled device uses the CLI and needs no listener.

1. Install the verified release files and manifest in `/opt/private-directory`. Install the trusted launcher in `/usr/local/libexec/private-directory-launch` and the verified offline public key in `/etc/private-directory/root-public.pem`. Keep these files root-owned and readable by the service.
2. Create a local service account and group named `private-directory`. Place each enrolled instance's private state in its own `/var/lib/private-directory/<instance>` directory owned by that account with mode `0700`. Place its signed `policy.json` and `policy.json.sig` in `/etc/private-directory/<instance>`, readable by the service and writable only by an administrator.
3. Set `RELEASE_PIN=<trusted manifest hash>` in `/etc/private-directory/release.env` and install the two templates under `/etc/systemd/system/`. The template listens on `127.0.0.1:9443`. For any other enrolled endpoint, run `systemctl edit private-directory@<instance>.socket` and supply the two assignments below, replacing the sample IP and port with the signed values.
4. Run `systemctl daemon-reload` and `systemctl enable --now private-directory@<instance>.socket`. Use `journalctl -u private-directory@<instance>.service` to inspect startup and quarantine events.

```ini
[Socket]
ListenStream=
ListenStream=192.168.50.10:9443
```

The private transport requires a routable network between peers. The socket supervisor and durable state remain on each peer host during idle periods. Use separate physical hosts or VMs to avoid placing independent trust roles under one operating-system account.

## Windows AD-backed access

AD-backed verifier peers use the OpenLDAP `ldapsearch` client and contact their configured domain controller over TLS. Native AD account status and effective security groups are read after correct codes and again before each resource authorization. Device and resource bindings still come from the signed policy. Place the pinned CA bundle at `ad-ca.pem` and the dedicated LDAP bind secret at `ad-bind.secret` in the verifier state directory. The secret must contain the exact value with no newline and have mode `0600`. The state owner must own the file. Resource owners and client devices do not need these files. The [Windows runbook](windows/README.md#4-use-live-ad-identities-and-groups-in-the-private-gateway) covers provisioning and validation.
