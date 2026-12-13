# Windows Server 2025 Active Directory deployment

The [PowerShell module](PrivateAd.psm1) configures native Windows Server roles. Use Windows PowerShell 5.1 as an administrator on the appropriate machines. Use isolated Server 2025 VMs for domain controllers and a Windows Pro, Enterprise or Education domain client. For file sharing use a domain member file server. AD-integrated DNS and the domain controllers are private infrastructure. For an existing forest, skip forest creation and review the dedicated `PrivateDirectory` OU and GPO scope before applying it. [Microsoft AD DS deployment](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/install-active-directory-domain-services--level-100-)

## 1. Create and join the domain

Give each server a stable private address. Configure the replica, file server and workstations to use your internal AD DNS servers. Set a healthy time source for the forest and use a private DNS namespace appropriate for your organization. The example `ad.example.test` is for a lab. Keep `PrivateAd.psm1` and `PrivateAd.Operations.ps1` in the same directory. Verify both files against your trusted deployment copies before import.

On the first, standalone Windows Server 2025 domain controller:

```powershell
Import-Module .\PrivateAd.psm1
Install-PrivateAdForest -Domain ad.example.test -NetBios PRIVATEAD -Restart
```

After the first DC restarts, run the following from an authorized management machine with the AD and Group Policy RSAT modules installed:

```powershell
Import-Module .\PrivateAd.psm1
Install-PrivateAdManagementTools -IncludeGroupPolicy
Initialize-PrivateAdLayout -Domain ad.example.test
Test-PrivateAdHealth -Domain ad.example.test
```

On a second Server 2025 VM configured to use the first DC for DNS:

```powershell
Import-Module .\PrivateAd.psm1
Add-PrivateAdController -Domain ad.example.test -Credential (Get-Credential) -Restart
```

On each workgroup workstation and the file server, use an account delegated to join computers to the managed OU. Use `-Role Workstations` for PCs and `-Role Servers` for the file server.

```powershell
Import-Module .\PrivateAd.psm1
Join-PrivateAdComputer -Domain ad.example.test -Credential (Get-Credential) -Role Workstations -Restart
```

The profile scopes LDAP client signing and SMB signing policies to its workstation and server OUs. Native AD administration through ADUC, Group Policy Management and RSAT covers further directory operations such as site topology, delegation, schema administration, trusts, DNS and organizational policy.

## 2. Enable passwordless Windows user sign-in

Use a trusted Enterprise CA or supported smart-card PKI. Issue suitable DC/KDC certificates and publish the issuing CA as trusted for domain authentication. For each user, issue a smart-card certificate with Client Authentication and Smart Card Logon EKUs, a user UPN, and a matching AD SID security extension. Keep the private key on the user's smart card. The CA operator can enroll on behalf of the disabled account using a restricted enrollment-agent workflow. Verify the enrollment and certificate chain before enabling the user. [Smart-card policy](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-group-policy-and-registry-settings) · [Certificate mapping requirements](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)

Publish the intended template on the issuing CA and grant Read and Enroll to the designated enrollment identities. In a test forest, direct self-enrollment can use these permissions scoped to a disposable test user. If AD CS reports `CERTSRV_E_TEMPLATE_DENIED`, check the template's Security tab and the requester named in the CA's failed request.

```powershell
New-PrivateAdUser -Domain ad.example.test -User alice -DisplayName 'Alice Analyst'
# Issue the trusted hardware-backed smart card, then export only its public certificate.
Enable-PrivateAdUser -Domain ad.example.test -User alice -CertificatePath C:\Enrollment\alice.cer
Set-PrivateAdMembership -Domain ad.example.test -User alice -Group PD-Staff
Set-PrivateAdMembership -Domain ad.example.test -User alice -Group PD-FileReaders
```

The account starts disabled with a randomly generated AD bootstrap secret that is never distributed to the user. The module checks the public certificate and enables smart-card-required sign-in. Keep separately governed recovery and DSRM credentials. For the private gateway, enroll two TOTP authenticators separately using the [peer guide](../PEERS.md). Entering OTPs at the Windows logon screen would require a supported Windows authentication path capable of obtaining native Kerberos credentials.

## 3. Create a native SMB share with AD security groups

On the joined member file server, choose an existing data-drive parent and a new share directory. The module creates an encrypted SMB share, enables access-based enumeration, and applies a protected NTFS ACL. Administrators and SYSTEM retain NTFS management. `PD-FileReaders` gets read, `PD-FileEditors` gets change, and `PD-FileDeny` is explicitly denied. Rerunning the command against the same configured share verifies ACLs and reports drift. [Microsoft SMB share settings](https://learn.microsoft.com/en-us/powershell/module/smbshare/new-smbshare)

```powershell
Install-PrivateAdManagementTools
New-PrivateAdFileShare -Domain ad.example.test -Name Handbook -Path D:\Shares\Handbook
Get-SmbShareAccess -Name Handbook
```

## 4. Use live AD identities and groups in the private gateway

Configure LDAPS on the PDC emulator with a certificate trusted by your private CA bundle. Its DNS SAN must contain the PDC's FQDN. Configure the DC to offer TLS 1.2 or later. The gateway uses a dedicated, nonprivileged directory reader and binds over verified TLS to TCP 636. Use the CA of the **LDAPS server certificate**, in PEM format. The gateway uses this connection for directory reads. It never sends a user’s TOTP codes or stores the native user’s account password. [Microsoft LDAPS certificate configuration](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/configure-ldap-signing-certificates)

From a Windows management machine, rerun the layout initializer if this forest was deployed with an earlier version. Create a dedicated bind account, then export the connection settings. Use the secure prompt to enter a generated service secret. Keep the service account dedicated to LDAPS and avoid granting it administrator roles or write permissions. A Windows LDAPS health check uses your current Kerberos identity. The verifier's later `verify-ad` check tests the actual service bind.

```powershell
Initialize-PrivateAdLayout -Domain ad.example.test
Test-PrivateAdLdaps -Domain ad.example.test

New-PrivateAdLdapReader -Domain ad.example.test -User pd-ldap-reader `
  -Password (Read-Host 'Dedicated LDAP bind secret' -AsSecureString)

Export-PrivateAdConnection -Domain ad.example.test -BindUser pd-ldap-reader `
  -CaBundlePath .\ad-ca.pem | Set-Content -LiteralPath .\ad-connection.json -Encoding UTF8
```

Follow the [peer setup](../PEERS.md#run-a-three-peer-pilot) through peer creation and policy drafting. Create `bindings.json` on the Windows management machine. Replace the placeholders with the verifier and device IDs emitted by `init`.

```json
{
  "alice": {
    "verifier": "p-<verifier-certificate-sha256>",
    "devices": ["p-<alice-device-certificate-sha256>"]
  }
}
```

Export users from AD. This establishes each managed person's immutable SID, distinguished name, and enrolled device designations. The optional snapshot groups are used only when the policy is created without a live AD connection.

```powershell
Export-PrivateAdPeerUsers -Domain ad.example.test -BindingsPath .\bindings.json |
    Set-Content -LiteralPath .\peer-users.json -Encoding UTF8
```

On the signer, stage a higher policy revision with both exports. Inspect the DNS name, CA fingerprint and SIDs before signing. Use group names from the signed group-to-SID map, such as `group:staff` or `group:readers`, in the ACL. Use `sid:S-1-5-21-…` for individual AD grants.

```sh
run sync-ad --base "$LAB/policy.json" --users "$LAB/peer-users.json" \
  --connection "$LAB/ad-connection.json" --revision 2 --minutes 1440 > "$LAB/policy.next.json"
openssl pkeyutl -sign -rawin -inkey "$LAB/signer/root-private.pem" \
  -in "$LAB/policy.next.json" -out "$LAB/policy.next.json.sig"
```

Stage the signed pair on each peer. On each **verifier**, install the OS `ldapsearch` client from OpenLDAP, put the exact certificate bundle in the state directory as `ad-ca.pem`, and put the exact bind secret in a state-owner-only file named `ad-bind.secret` with mode `0600`. Write the secret using your private provisioning mechanism without a trailing newline. Use internal DNS for the verifier's DC lookup. Run the following on Alice's verifier before enabling the listener.

```sh
run verify-ad --node "$LAB/verifier" --policy "$LAB/policy.next.json" alice
```

The verifier checks the account after valid TOTP codes and checks account status and effective group SIDs again on every protected action. Live nested AD group changes, account disablement, lockout and expiration take effect when visible to the signed DC. A directory outage or incomplete LDAP result denies access and ends that gateway session. New users, moved or renamed directory objects, changed verifier/device assignments, DC changes, and CA rotations require a new signed policy. Existing sessions end when a peer adopts a new policy. This profile pins one DC per policy, typically the PDC emulator. Prepare a signed configuration update if transferring that role and changing the lookup target. [Microsoft AD tokenGroups](https://learn.microsoft.com/en-us/windows/win32/ad/security-properties)

## 5. Run native AD operations

### Inventory, sites and additional domains

```powershell
Get-PrivateAdInventory -Domain ad.example.test | ConvertTo-Json -Depth 6
Initialize-PrivateAdSite -Domain ad.example.test -Name BranchA `
  -SiteLink DEFAULTIPSITELINK -Subnets '10.30.20.0/24'
New-PrivateAdComputer -Domain ad.example.test -Name APP01 -Role Servers
```

The inventory includes forest domains, trusts, all five FSMO role holders, global-catalog and read-only status, DC sites, site links, subnets, and naming contexts. To install a branch RODC, run `Add-PrivateAdController` on a clean server with `-ReadOnly -Site BranchA`. Create a child domain on a separate unpromoted server with `Install-PrivateAdChildDomain`, supplying the parent DNS domain, child label, NetBIOS name and authorized forest credentials. Use native Active Directory Domains and Trusts for external and forest trust creation, and Sites and Services for directory server moves and replication schedules. [Microsoft replication and topology](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/powershell/introduction-to-active-directory-replication-and-topology-management-using-windows-powershell--level-100-) · [Microsoft AD DS deployment](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/install-active-directory-domain-services--level-100-)

### Managed Windows application identities

Create a KDS root key using the documented process when one is needed, and let it replicate before deploying gMSAs. Create a custom managed security group for the approved host computer accounts. Restrict membership changes to the administrators who may allow hosts to retrieve the service credential.

```powershell
New-PrivateAdGroup -Domain ad.example.test -Name PD-AppHosts
Add-ADGroupMember -Identity PD-AppHosts -Members 'APP01$' -Server dc1.ad.example.test
New-PrivateAdManagedServiceAccount -Domain ad.example.test -Name appweb -HostGroup PD-AppHosts

# Run on the approved member server after refreshing its computer credentials.
Install-ADServiceAccount -Identity appweb
Test-ADServiceAccount -Identity appweb
```

Use the built-in Windows service configuration to run the workload under the gMSA. [Microsoft gMSA management](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts) · [KDS root-key setup](https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/create-the-key-distribution-services-kds-root-key)

### Backup and recovery

Run the system-state command locally on each DC selected by your backup plan with a dedicated backup volume. Export the GPOs to a separately protected directory. The commands report native backup failures, and the system-state command enumerates recoverable backup versions after the backup.

```powershell
Backup-PrivateAdDomainController -BackupVolume E:
Backup-PrivateAdGroupPolicy -Domain ad.example.test -Path E:\GpoBackups
Get-PrivateAdDeletedUser -Domain ad.example.test
```

Use the AD Recycle Bin after enabling it through your forest change process. Enabling it is irreversible. Object restoration can restore old group memberships and access. Review the specific object before restoring it with AD Administrative Center or `Restore-ADObject`. Practice an isolated system-state recovery with the approved DSRM credentials, and use the Microsoft forest recovery sequence for a forest-wide incident. [AD Recycle Bin](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/active-directory-recycle-bin) · [Microsoft forest recovery guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide)

After a recovery reboot, verify that AD and DNS are available and that the controller publishes SYSVOL and NETLOGON. In the single-controller lab, DFS Replication logged a configuration polling failure during startup. Restarting DFS Replication after AD and DNS were ready let both shares publish. Clearing the member's DNS cache and restarting Netlogon then restored controller discovery and the member's secure channel. [Microsoft SYSVOL troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/troubleshoot-missing-sysvol-and-netlogon-shares)

## Acceptance checks

- Run `Test-PrivateAdHealth` after adding the replica. It checks DNS locator records, SYSVOL and NETLOGON, AD replication failures, and the expected GPO links and configured values.
- Join a Windows client and sign in using the issued smart card. Use `klist` to confirm a Kerberos ticket and `gpresult /r` to confirm workstation policy.
- Verify native SMB access separately as a reader, editor, blocked user and user without a grant. Check encryption in `Get-SmbConnection` and server permissions with `Get-SmbShareAccess` and `Get-Acl`.
- Verify LDAPS using both the Windows and verifier checks. Sign in with two codes, then remove an allowed group or disable the native account and confirm the next peer access check denies it without publishing a policy. Repeat with a nested security group and with the DC unreachable. Test peer restart and on-demand idle exit.
- Confirm the expected DC is writable or read-only, belongs to its intended site, and passes replication and DNS checks. Confirm that only approved member servers can install the gMSA. Perform a restore rehearsal in an isolated lab.
