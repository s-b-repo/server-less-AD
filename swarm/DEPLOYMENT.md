# Swarm deployment and operations

This runbook prepares a hardened pilot on four independently managed Linux PCs. Review the [production gates](SECURITY_REVIEW.md) before using real identities or sensitive resources. Use private routed connectivity and the same reviewed Python, OpenSSL and cryptography packages as the qualified release. The pinned peer addresses should be directly reachable because incoming connections are checked against the enrolled source address.

## Install and isolate the peer

- Install `deploy/systemd/private-swarm@.service` on each PC. Create a dedicated, login-disabled service user named `private-swarm` and an access group named `swarm-users`. Add only intended local users to the access group. Give the service user a separate UID from all interactive users.
- Place the verified launcher at `/usr/local/libexec/private-swarm/launch` and the signed release at `/opt/private-swarm/release`. Install the public anchor at `/etc/private-swarm/anchor.pem`, with the signed enrollment and signature under `/etc/private-swarm/<member>/`. Keep these paths administrator-owned. The launcher, release and public anchor need read access for local clients. The service must be able to read its enrolled configuration.
- Set `SWARM_RELEASE_PIN=<reviewed SHA-256 manifest hash>` in the administrator-owned `/etc/private-swarm/<member>/release.env`. Keep the signing key offline. Transmit only each peer's own TOTP factor seeds over the administrative provisioning channel. The lab runner uses synthetic credentials and should be kept separate from production operator tooling.
- Enroll the peer as the service UID and keep its identity and database under `/var/lib/private-swarm/<member>` with mode `0700`. Use the `--state-key` option to generate and provision a separate 32-byte replica key. For the unit, protect this key with a host-qualified `systemd-creds` workflow and install the encrypted credential at `/etc/private-swarm/<member>/replica.key.cred`. The decrypted file is delivered to the service at `%d/replica.key`. Keep a controlled recovery copy of the key apart from encrypted backups. Test TPM-backed credential loading and recovery on the deployment image. [systemd credential handling](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- Restrict ingress on the peer port to the three other enrolled IPs and the local peer address. Size the systemd resource limits and run the four-peer acceptance check before enabling the instance. Protect the service UID, runtime directory and package updates with operating system controls.
- Start the appropriate instance with `systemctl enable --now private-swarm@<member>.service`. Inspect its log and peer status, then prove sign-in and authorization with a local non-service UID. The unit uses the socket at `/run/private-swarm-<member>/control.sock`.

Run the end-user CLI with the installed public files and the trusted pin.

```sh
/usr/local/libexec/private-swarm/launch /opt/private-swarm/release /etc/private-swarm/anchor.pem PIN \
  local --socket /run/private-swarm-pc1/control.sock login alice
```

Run `get alice handbook --via pc2` or `logout alice` in place of `login alice`. Logout clears the local UID's saved session. A ticket already exported by an authorized service process remains valid until expiry or a committed policy change.

## Promote a signed update

1. Record each peer's current revision, head, signed enrollment digest and release pin. Drain directory mutations and verify all peers agree. Resolve any unfinished change before the maintenance window.
2. Export verified encrypted snapshots and protect key recovery material separately. Sign and stage the reviewed release on each PC. Distribute its pin through the existing administrative channel and leave the original enrollment file and signature in place.
3. Stop the peer services, switch the root-owned packages and pins, and restart the peers with the new configuration. Use a coordinated deployment for protocol changes. Verify the same revision and head, all peers healthy, and a successful two-code sign-in and resource check.
4. Use the previous signed release only as an explicitly approved, compatible software rollback. Keep the current verified data. A rollback of the database has different replay and quorum implications.

If a publisher was interrupted, resume the same authorized change. That publisher retries its durable approval receipts. Two matching receipts authorize completing that exact operation after the original session expires. When at most one peer locked a vote, the others can still approve a fresh login for the manager to re-submit the same scoped change. Keep the elected publisher available until it finishes. Use the audit log and encrypted snapshots for incident analysis.

## Backup and incident recovery

Use the administrator CLI `backup --node NODE --enrollment ENROLLMENT --member MEMBER --state-key KEY --output DESTINATION` through the trusted launcher. The command creates a new `0600` snapshot, verifies its authenticated ciphertext and refuses to overwrite an existing backup. Retrieve the backup key through the separate recovery path instead of alongside the snapshot.

Treat all backups as offline archives. Never replace multiple serving replicas with historical snapshots. In an actual compromise, isolate the affected network address and preserve evidence. With three healthy peers, operate within quorum while deciding on re-enrollment. If a key or factor seed may have been disclosed, provision replacements through a new independently approved realm. Validate a real recovery on an isolated network before using any recovered state. Full rollback-resistant restoration and live quorum membership change are production gates.

Monitor peer quorum, local and remote quarantine, failed supervision, clock synchronization and disk usage. Busy replicas are retryable. A detected integrity change requires investigation and a controlled restart with verified files. Retain and review committed change events outside the peer's writable storage.
