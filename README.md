# Private Directory

A passwordless directory with per-resource access control and post-quantum transport on a private network. **Users enter two independent 8-digit TOTP codes in place of an account password** when signing in to the private service. They use two authenticators and an enrolled client device. Failed attempts consume the submitted codes and carry no progress into the next attempt.

| Deployment | What it provides |
| --- | --- |
| [Serverless identity swarm](swarm/README.md) | Four equal peers replicate encrypted account and ACL state, verify two TOTP codes with a three-peer quorum, enforce delegated account management, and challenge peers for integrity over post-quantum TLS. No dedicated server or domain is required. |
| [On-demand passwordless directory](PEERS.md) | Signed users, groups and ACLs, TLS 1.3 with hybrid ML-KEM key exchange and mutually pinned ML-DSA-65 peers, replay-safe sign-in, revocable device sessions, and tamper detection. Workers start on connection and stop when idle. Peers connect by private IP address. |
| [Windows AD DS integration](windows/README.md) | Native Windows Server 2025 forest, DNS, Kerberos, LDAP, Windows domain join, Group Policy, replication, directory groups, smart-card sign-in, and encrypted SMB with NTFS ACLs. Microsoft AD DS supplies the native protocols and administration tools. Verify native account status and nested security groups live over LDAPS. Includes site and subnet setup, child domains, read-only controllers, managed service accounts, and backup and recovery workflows. |

The private directory can run independently of Windows. It provides a first-party CLI and an authorization protocol for enrolled services. Windows domain join and Kerberos require reachable domain controllers and an **internal** DNS domain. Windows interactive sign-in uses a strongly mapped smart card. Double-TOTP applies to the private directory's sign-in and access checks. The post-quantum TLS policy covers private-directory traffic. The native Windows services use their own protocol security. [Microsoft AD DS DNS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/dns-and-ad-ds) · [Windows authentication providers](https://learn.microsoft.com/en-us/windows/win32/secauthn/credential-providers-in-windows)

> **Rust port**: [server-less-AD-rs](https://github.com/s-b-repo/server-less-AD-rs)
> carries the same directory core (double-TOTP, ACLs, sealed state, ML-DSA-65
> identity, hybrid TLS, worker pools) to Windows, Linux and macOS.

## Verification

```sh
python3 -B -W error::ResourceWarning -m unittest -v
```

See the [Windows acceptance checks](windows/README.md#acceptance-checks) for a domain-joined client, smart card, Group Policy and file server. The security model, deployment trust anchors and recovery limits are described in the [peer guide](PEERS.md#how-access-works).
