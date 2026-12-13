#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-PrivateAdContext {
    param([Parameter(Mandatory)][string]$Domain)
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw 'The Active Directory PowerShell module is required. On Windows Server run Install-PrivateAdManagementTools.'
    }
    Import-Module ActiveDirectory -ErrorAction Stop
    $discovered = Get-ADDomain -Identity $Domain -Server $Domain -ErrorAction Stop
    $native = Get-ADDomain -Identity $Domain -Server $discovered.PDCEmulator -ErrorAction Stop
    $root = "OU=PrivateDirectory,$($native.DistinguishedName)"
    [pscustomobject]@{
        Domain = $native
        Server = $native.PDCEmulator
        Root = $root
        People = "OU=People,$root"
        Groups = "OU=Groups,$root"
        Workstations = "OU=Workstations,$root"
        Servers = "OU=Servers,$root"
        ServiceAccounts = "OU=ServiceAccounts,$root"
    }
}

function Install-PrivateAdManagementTools {
    [CmdletBinding(SupportsShouldProcess)]
    param([switch]$IncludeGroupPolicy)
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($os.ProductType -eq 1) {
        throw 'Install the Active Directory RSAT capabilities from Windows Optional Features on this client.'
    }
    Import-Module ServerManager -ErrorAction Stop
    $features = @('RSAT-AD-PowerShell')
    if ($IncludeGroupPolicy) { $features += 'GPMC' }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install $($features -join ', ')")) {
        $result = Install-WindowsFeature -Name $features -ErrorAction Stop
        if (-not $result.Success) { throw "Management tools installation failed: $($result.ExitCode)." }
        $result
    }
}

function Assert-PrivateAdDns {
    param([Parameter(Mandatory)][string]$Domain)
    foreach ($service in @('_ldap._tcp.dc._msdcs', '_kerberos._tcp')) {
        $records = @(Resolve-DnsName -Name "$service.$Domain" -Type SRV -DnsOnly -ErrorAction Stop |
            Where-Object Type -eq SRV)
        if ($records.Count -eq 0) { throw "Internal DNS has no $service record for $Domain." }
    }
}

function Install-PrivateAdForest {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidatePattern('^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}$')]
        [string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z][A-Za-z0-9-]{0,14}$')][string]$NetBios,
        [Security.SecureString]$DsrmPassword,
        [switch]$Restart
    )
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($system.PartOfDomain -or $os.ProductType -ne 3 -or [int]$os.BuildNumber -lt 26100) {
        throw 'Create the forest on a standalone Windows Server 2025 or newer member server.'
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install AD DS forest $Domain")) { return }
    if (-not $DsrmPassword) { $DsrmPassword = Read-Host 'New DSRM password' -AsSecureString }
    Install-WindowsFeature AD-Domain-Services -IncludeManagementTools -ErrorAction Stop | Out-Null
    Import-Module ADDSDeployment -ErrorAction Stop
    $promotion = @{
        DomainName = $Domain
        DomainNetbiosName = $NetBios
        DomainMode = 'Win2025'
        ForestMode = 'Win2025'
        InstallDns = $true
        SafeModeAdministratorPassword = $DsrmPassword
        NoRebootOnCompletion = -not $Restart
        ErrorAction = 'Stop'
    }
    Test-ADDSForestInstallation @promotion | Out-Host
    Install-ADDSForest @promotion -Force
}

function Add-PrivateAdController {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][PSCredential]$Credential,
        [Security.SecureString]$DsrmPassword,
        [string]$Site,
        [switch]$ReadOnly,
        [switch]$Restart
    )
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($os.ProductType -ne 3 -or [int]$os.BuildNumber -lt 26100) {
        throw 'Use an unpromoted Windows Server 2025 or newer server for this forest.'
    }
    Assert-PrivateAdDns $Domain
    if ($ReadOnly -and -not $Site) { throw 'A read-only domain controller needs an existing AD site.' }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Add a DNS domain controller for $Domain")) { return }
    if (-not $DsrmPassword) { $DsrmPassword = Read-Host 'New DSRM password for this DC' -AsSecureString }
    Install-WindowsFeature AD-Domain-Services -IncludeManagementTools -ErrorAction Stop | Out-Null
    Import-Module ADDSDeployment -ErrorAction Stop
    $promotion = @{
        DomainName = $Domain
        Credential = $Credential
        SafeModeAdministratorPassword = $DsrmPassword
        InstallDns = $true
        NoRebootOnCompletion = -not $Restart
        ErrorAction = 'Stop'
    }
    if ($Site) { $promotion.SiteName = $Site }
    if ($ReadOnly) { $promotion.ReadOnlyReplica = $true }
    Test-ADDSDomainControllerInstallation @promotion | Out-Host
    Install-ADDSDomainController @promotion -Force
}

function Join-PrivateAdComputer {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][PSCredential]$Credential,
        [ValidateSet('Workstations', 'Servers')][string]$Role = 'Workstations',
        [switch]$Restart
    )
    Assert-PrivateAdDns $Domain
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    if ($system.PartOfDomain) {
        if ($system.Domain -ine $Domain) { throw "This computer already belongs to $($system.Domain)." }
        return
    }
    if ($Domain -notmatch '^(?:[A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z][A-Za-z0-9-]*$') {
        throw 'Use the internal DNS domain name.'
    }
    $namingContext = (($Domain -split '\.') | ForEach-Object { "DC=$_" }) -join ','
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Join $Domain in the $Role OU")) {
        Add-Computer -DomainName $Domain -OUPath "OU=$Role,OU=PrivateDirectory,$namingContext" `
            -Credential $Credential -Restart:$Restart -ErrorAction Stop
    }
}

function Get-PrivateAdGpoSettings {
    $settings = @{
        Workstations = @(
            @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP'; ValueName = 'LDAPClientIntegrity'; Value = 2 }
            @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; ValueName = 'RequireSecuritySignature'; Value = 1 }
        )
        Servers = @(
            @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP'; ValueName = 'LDAPClientIntegrity'; Value = 2 }
            @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; ValueName = 'RequireSecuritySignature'; Value = 1 }
            @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'RequireSecuritySignature'; Value = 1 }
        )
    }
    $settings
}

function Initialize-PrivateAdLayout {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Domain)
    $context = Get-PrivateAdContext $Domain
    Import-Module GroupPolicy -ErrorAction Stop
    if (-not $PSCmdlet.ShouldProcess($Domain, 'Create the PrivateDirectory OUs, groups and baseline GPOs')) { return }

    $ouPaths = [ordered]@{
        PrivateDirectory = $context.Domain.DistinguishedName
        People = $context.Root
        Groups = $context.Root
        Workstations = $context.Root
        Servers = $context.Root
        ServiceAccounts = $context.Root
    }
    foreach ($name in $ouPaths.Keys) {
        $parent = $ouPaths[$name]
        $existing = Get-ADOrganizationalUnit -Filter "Name -eq '$name'" -SearchBase $parent -SearchScope OneLevel `
            -Server $context.Server -ErrorAction Stop
        if (-not $existing) {
            New-ADOrganizationalUnit -Name $name -Path $parent -ProtectedFromAccidentalDeletion $true `
                -Server $context.Server -ErrorAction Stop
        }
    }
    foreach ($name in @('PD-Staff', 'PD-FileReaders', 'PD-FileEditors', 'PD-FileDeny')) {
        $group = Get-ADGroup -Filter "SamAccountName -eq '$name'" -Server $context.Server -ErrorAction Stop
        if (-not $group) {
            New-ADGroup -Name $name -SamAccountName $name -GroupScope Global -GroupCategory Security `
                -Path $context.Groups -Server $context.Server -ErrorAction Stop
        } elseif (-not $group.DistinguishedName.EndsWith(",$($context.Groups)", [StringComparison]::OrdinalIgnoreCase) -or
            $group.GroupCategory -ne 'Security' -or $group.GroupScope -ne 'Global') {
            throw "Group $name already exists with an unexpected location, scope, or type."
        }
    }
    $baseline = Get-PrivateAdGpoSettings
    $parameters = @{ Domain = $context.Domain.DNSRoot; Server = $context.Server; ErrorAction = 'Stop' }
    foreach ($role in @('Workstations', 'Servers')) {
        $name = "PrivateDirectory $role Security"
        $gpo = Get-GPO -All @parameters | Where-Object DisplayName -eq $name
        if (-not $gpo) {
            $gpo = New-GPO -Name $name -Comment 'Managed by PrivateAd' @parameters
        } elseif (@($gpo).Count -ne 1 -or $gpo.Description -ne 'Managed by PrivateAd') {
            throw "GPO name $name is in use outside this profile."
        }
        foreach ($setting in $baseline[$role]) {
            Set-GPRegistryValue -Guid $gpo.Id -Type DWord @setting @parameters | Out-Null
        }
        $target = $context.$role
        $link = (Get-GPInheritance -Target $target @parameters).GpoLinks | Where-Object GpoId -eq $gpo.Id
        if (-not $link) {
            New-GPLink -Guid $gpo.Id -Target $target -LinkEnabled Yes @parameters | Out-Null
        } elseif (-not $link.Enabled) {
            Set-GPLink -Guid $gpo.Id -Target $target -LinkEnabled Yes @parameters | Out-Null
        }
    }
}

function Get-PrivateAdManagedUser {
    param([string]$Identity, $Context)
    $account = Get-ADUser -Identity $Identity -Server $Context.Server -ErrorAction Stop
    if (-not $account.DistinguishedName.EndsWith(",$($Context.People)", [StringComparison]::OrdinalIgnoreCase)) {
        throw "Account $Identity is outside the managed People OU."
    }
    $account
}

function Get-PrivateAdManagedGroup {
    param([string]$Identity, $Context)
    $group = Get-ADGroup -Identity $Identity -Server $Context.Server -ErrorAction Stop
    if ($group.GroupCategory -ne 'Security' -or
        -not $group.DistinguishedName.EndsWith(",$($Context.Groups)", [StringComparison]::OrdinalIgnoreCase)) {
        throw "Group $Identity is outside the managed security group scope."
    }
    $group
}

function New-PrivateAdUser {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9_-]{0,19}$')][string]$User,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$DisplayName
    )
    $context = Get-PrivateAdContext $Domain
    if (-not $PSCmdlet.ShouldProcess($User, 'Create an inactive certificate sign-in account')) { return }
    $secret = New-Object byte[] 48
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $random.GetBytes($secret)
        $password = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($secret)) -AsPlainText -Force
        try {
            $account = New-ADUser -Name $User -DisplayName $DisplayName -SamAccountName $User `
                -UserPrincipalName "$User@$($context.Domain.DNSRoot)" -Path $context.People `
                -AccountPassword $password -Enabled $false -PassThru -Server $context.Server -ErrorAction Stop
        } finally {
            $password.Dispose()
        }
    } finally {
        [Array]::Clear($secret, 0, $secret.Length)
        $random.Dispose()
    }
    Set-ADUser -Identity $account -SmartcardLogonRequired $true -Server $context.Server -ErrorAction Stop
    Get-PrivateAdManagedUser $User $context | Select-Object SamAccountName, SID, Enabled
}

function Enable-PrivateAdUser {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$CertificatePath
    )
    $context = Get-PrivateAdContext $Domain
    $account = Get-PrivateAdManagedUser $User $context
    $path = (Resolve-Path -LiteralPath $CertificatePath -ErrorAction Stop).ProviderPath
    if ([IO.Path]::GetExtension($path) -ine '.cer') { throw 'Supply the public smart-card certificate as a .cer file.' }
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($path)
    try {
        $usingExtension = $certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }
        $ekus = @($usingExtension.EnhancedKeyUsages | ForEach-Object Value)
        if ('1.3.6.1.4.1.311.20.2.2' -notin $ekus -or '1.3.6.1.5.5.7.3.2' -notin $ekus) {
            throw 'The certificate requires Smart Card Logon and Client Authentication EKUs.'
        }
        $sidExtension = $certificate.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.25.2' }
        if (-not $sidExtension) { throw 'The certificate has no AD SID security extension.' }
        $sids = [regex]::Matches([Text.Encoding]::ASCII.GetString($sidExtension.RawData), 'S-1-5-21-\d+-\d+-\d+-\d+')
        if ($sids.Count -ne 1 -or $sids[0].Value -cne $account.SID.Value -or -not $certificate.Verify()) {
            throw 'The certificate SID or certificate chain could not be validated.'
        }
        if ($PSCmdlet.ShouldProcess($User, 'Enable domain sign-in with a strongly mapped smart card')) {
            Set-ADUser -Identity $account.ObjectGUID -SmartcardLogonRequired $true -Enabled $true `
                -Server $context.Server -ErrorAction Stop
            $updated = Get-ADUser -Identity $account.ObjectGUID -Properties SmartcardLogonRequired `
                -Server $context.Server -ErrorAction Stop
            if (-not ($updated.Enabled -and $updated.SmartcardLogonRequired)) {
                throw 'Active Directory did not confirm that the account is enabled and requires a smart card.'
            }
        }
    } finally {
        $certificate.Dispose()
    }
}

function Disable-PrivateAdUser {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Domain, [Parameter(Mandatory)][string]$User)
    $context = Get-PrivateAdContext $Domain
    $account = Get-PrivateAdManagedUser $User $context
    if ($PSCmdlet.ShouldProcess($User, 'Disable the domain identity')) {
        Disable-ADAccount -Identity $account -Server $context.Server -ErrorAction Stop
    }
}

function Set-PrivateAdMembership {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$Group,
        [ValidateSet('Present', 'Absent')][string]$State = 'Present'
    )
    $context = Get-PrivateAdContext $Domain
    $account = Get-PrivateAdManagedUser $User $context
    $role = Get-PrivateAdManagedGroup $Group $context
    $members = Get-ADGroupMember -Identity $role -Server $context.Server -ErrorAction Stop
    $present = $account.DistinguishedName -in @($members | ForEach-Object DistinguishedName)
    if ($State -eq 'Present' -and -not $present -and $PSCmdlet.ShouldProcess($User, "Add to $Group")) {
        Add-ADGroupMember -Identity $role -Members $account -Server $context.Server -ErrorAction Stop
    } elseif ($State -eq 'Absent' -and $present -and $PSCmdlet.ShouldProcess($User, "Remove from $Group")) {
        Remove-ADGroupMember -Identity $role -Members $account -Server $context.Server -Confirm:$false -ErrorAction Stop
    }
}

function Get-PrivateAdAclRules {
    param([Security.AccessControl.DirectorySecurity]$Acl)
    $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {
        "$($_.IdentityReference.Value)|$($_.AccessControlType)|$([int]$_.FileSystemRights)|" +
            "$($_.InheritanceFlags)|$($_.PropagationFlags)|$($_.IsInherited)"
    }
}

function New-PrivateAdFileShare {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z][A-Za-z0-9_-]{0,63}$')][string]$Name,
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z]:\\[^\\]+')][string]$Path,
        [string[]]$ReadGroup = @('PD-FileReaders'),
        [string[]]$ChangeGroup = @('PD-FileEditors'),
        [string[]]$DenyGroup = @('PD-FileDeny')
    )
    $context = Get-PrivateAdContext $Domain
    Import-Module SmbShare -ErrorAction Stop
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    if (-not $computer.PartOfDomain -or $computer.Domain -ine $Domain -or $computer.DomainRole -ge 4) {
        throw 'Create custom file shares on a domain member server.'
    }
    $fullPath = [IO.Path]::GetFullPath($Path).TrimEnd([char]'\')
    if ((Split-Path -Qualifier $fullPath) -ieq $fullPath -or
        $fullPath.Substring(2).Contains(':') -or $fullPath.Substring(3) -match '(^|\\)\.\.?($|\\)') {
        throw 'Specify a new directory under a local data drive.'
    }
    $parent = Get-Item -LiteralPath (Split-Path -Path $fullPath -Parent) -ErrorAction Stop
    while ($parent) {
        if ($parent -isnot [IO.DirectoryInfo] -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The share path requires a local directory with no reparse points.'
        }
        $parent = $parent.Parent
    }
    if (@($ReadGroup | Where-Object { $_ -in $ChangeGroup }).Count -gt 0) {
        throw 'Use distinct groups for read and change permissions.'
    }
    $read = @($ReadGroup | Sort-Object -Unique | ForEach-Object { Get-PrivateAdManagedGroup $_ $context })
    $edit = @($ChangeGroup | Sort-Object -Unique | ForEach-Object { Get-PrivateAdManagedGroup $_ $context })
    $deny = @($DenyGroup | Sort-Object -Unique | ForEach-Object { Get-PrivateAdManagedGroup $_ $context })
    if ($read.Count + $edit.Count -eq 0) { throw 'At least one managed access group is required.' }
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $administrator = $admins.Translate([Security.Principal.NTAccount]).Value
    $accountName = { "$($context.Domain.NetBIOSName)\$($_.SamAccountName)" }
    $readers = @($read | ForEach-Object $accountName)
    $editors = @($edit | ForEach-Object $accountName)
    $blocked = @($deny | ForEach-Object $accountName)
    $description = 'Managed by PrivateAd'
    $expectedShareRules = @("$administrator|Allow|Full") +
        @($readers | ForEach-Object { "$_|Allow|Read" }) +
        @($editors | ForEach-Object { "$_|Allow|Change" }) +
        @($blocked | ForEach-Object { "$_|Deny|Full" })

    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($admins)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagation = [Security.AccessControl.PropagationFlags]::None
    foreach ($role in $deny) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $role.SID, 'FullControl', $inherit, $propagation, 'Deny'))
    }
    foreach ($principal in @($admins, $system)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $principal, 'FullControl', $inherit, $propagation, 'Allow'))
    }
    foreach ($role in $read) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $role.SID, 'ReadAndExecute', $inherit, $propagation, 'Allow'))
    }
    foreach ($role in $edit) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $role.SID, 'Modify', $inherit, $propagation, 'Allow'))
    }

    $share = Get-SmbShare -ErrorAction Stop | Where-Object Name -eq $Name
    $pathExists = Test-Path -LiteralPath $fullPath
    if ($pathExists) {
        $folder = Get-Item -LiteralPath $fullPath -ErrorAction Stop
        if ($folder -isnot [IO.DirectoryInfo] -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The destination is not a real directory.'
        }
        $existingAcl = Get-Acl -LiteralPath $fullPath -ErrorAction Stop
        $existingRules = @(Get-PrivateAdAclRules $existingAcl)
        $expectedRules = @(Get-PrivateAdAclRules $acl)
        if (-not $existingAcl.AreAccessRulesProtected -or -not $existingRules.Count -or
            (Compare-Object -ReferenceObject $expectedRules -DifferenceObject $existingRules)) {
            throw 'The existing directory has a different ACL. Review its permissions before changing it.'
        }
    }
    if ($share) {
        if (@($share).Count -ne 1 -or -not $pathExists -or $share.Path -ine $fullPath -or
            $share.Description -cne $description -or -not $share.EncryptData -or
            $share.FolderEnumerationMode -ne 'AccessBased') {
            throw 'The existing SMB share has a different path or security configuration.'
        }
        $observed = @(Get-SmbShareAccess -Name $Name -ErrorAction Stop |
            ForEach-Object { "$($_.AccountName)|$($_.AccessControlType)|$($_.AccessRight)" })
        if (Compare-Object -ReferenceObject $expectedShareRules -DifferenceObject $observed) {
            throw 'SMB share permissions have drifted.'
        }
        return $share
    }
    if (-not $PSCmdlet.ShouldProcess($fullPath, "Create encrypted ACL-controlled share $Name")) { return }
    if (-not $pathExists) {
        New-Item -ItemType Directory -Path $fullPath -ErrorAction Stop | Out-Null
        Set-Acl -LiteralPath $fullPath -AclObject $acl -ErrorAction Stop
    }
    $shareArguments = @{
        Name = $Name
        Path = $fullPath
        Description = $description
        EncryptData = $true
        FolderEnumerationMode = 'AccessBased'
        FullAccess = @($administrator)
        CachingMode = 'None'
        ErrorAction = 'Stop'
    }
    if ($readers.Count) { $shareArguments.ReadAccess = $readers }
    if ($editors.Count) { $shareArguments.ChangeAccess = $editors }
    if ($blocked.Count) { $shareArguments.NoAccess = $blocked }
    New-SmbShare @shareArguments
}

function Export-PrivateAdPeerUsers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][string]$BindingsPath,
        [hashtable]$GroupMapping = @{ staff = 'PD-Staff'; readers = 'PD-FileReaders'; editors = 'PD-FileEditors'; blocked = 'PD-FileDeny' }
    )
    $context = Get-PrivateAdContext $Domain
    $bindings = Get-Content -LiteralPath $BindingsPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($bindings -isnot [pscustomobject]) { throw 'Bindings must be a JSON object keyed by AD username.' }
    $membership = @{}
    foreach ($slug in $GroupMapping.Keys) {
        if ($slug -cnotmatch '^[a-z][a-z0-9_-]{0,47}$') { throw "Invalid peer group name $slug." }
        $group = Get-PrivateAdManagedGroup $GroupMapping[$slug] $context
        $membership[$slug] = @(Get-ADGroupMember -Identity $group -Recursive -Server $context.Server -ErrorAction Stop |
            ForEach-Object { $_.SID.Value })
    }
    $enabled = @{}
    Get-ADUser -Filter 'Enabled -eq $true' -SearchBase $context.People -SearchScope OneLevel `
        -Properties SmartcardLogonRequired -Server $context.Server -ErrorAction Stop |
        Where-Object SmartcardLogonRequired | ForEach-Object {
            $enabled[$_.SamAccountName.ToLowerInvariant()] = $_
        }
    $result = [ordered]@{}
    foreach ($entry in ($bindings.PSObject.Properties | Sort-Object Name)) {
        $user = $entry.Name
        if ($user -cnotmatch '^[a-z][a-z0-9_-]{0,19}$' -or $entry.Value -isnot [pscustomobject]) {
            throw "Invalid peer account binding for $user."
        }
        $binding = $entry.Value
        $keys = @($binding.PSObject.Properties.Name)
        if ($keys.Count -ne 2 -or 'verifier' -notin $keys -or 'devices' -notin $keys -or
            $binding.verifier -cnotmatch '^p-[0-9a-f]{64}$' -or $binding.devices -isnot [array] -or
            $binding.devices.Count -lt 1 -or $binding.devices.Count -gt 8) {
            throw "Invalid verifier/device binding for $user."
        }
        foreach ($device in $binding.devices) {
            if ($device -isnot [string] -or $device -cnotmatch '^p-[0-9a-f]{64}$') {
                throw "Invalid enrolled device for $user."
            }
        }
        if (-not $enabled.ContainsKey($user)) { continue }
        $sid = $enabled[$user].SID.Value
        $groups = @($membership.Keys | Where-Object { $sid -in $membership[$_] } | Sort-Object)
        $result[$user] = [ordered]@{
            ad_sid = $sid
            ad_dn = $enabled[$user].DistinguishedName
            verifier = $binding.verifier
            devices = @($binding.devices)
            groups = $groups
        }
    }
    ConvertTo-Json -InputObject $result -Depth 5
}

function Test-PrivateAdHealth {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Domain)
    Assert-PrivateAdDns $Domain
    $context = Get-PrivateAdContext $Domain
    Import-Module GroupPolicy -ErrorAction Stop
    $controllers = @(Get-ADDomainController -Filter * -Server $context.Server -ErrorAction Stop)
    if ($controllers.Count -eq 0) { throw 'No domain controllers found.' }
    foreach ($dc in $controllers) {
        foreach ($share in @('SYSVOL', 'NETLOGON')) {
            $unc = "\\$($dc.HostName)\$share"
            if (-not (Test-Path -LiteralPath $unc)) { throw "Cannot reach $unc." }
        }
    }
    $failures = @(Get-ADReplicationFailure -Target $Domain -Scope Domain -ErrorAction Stop)
    if ($failures.Count -gt 0) { throw 'AD reported replication failures. Inspect Get-ADReplicationFailure before proceeding.' }

    $parameters = @{ Domain = $context.Domain.DNSRoot; Server = $context.Server; ErrorAction = 'Stop' }
    $baseline = Get-PrivateAdGpoSettings
    foreach ($role in @('Workstations', 'Servers')) {
        $gpo = Get-GPO -Name "PrivateDirectory $role Security" @parameters
        $link = (Get-GPInheritance -Target $context.$role @parameters).GpoLinks | Where-Object GpoId -eq $gpo.Id
        if (-not $link -or -not $link.Enabled) { throw "Missing enabled GPO link for $role." }
        foreach ($setting in $baseline[$role]) {
            $value = Get-GPRegistryValue -Guid $gpo.Id -Key $setting.Key -ValueName $setting.ValueName @parameters
            if ($value.Value -ne $setting.Value -or $value.Type -ne 'DWord') {
                throw "GPO baseline drift for $role at $($setting.ValueName)."
            }
        }
    }
    [pscustomobject]@{
        Domain = $context.Domain.DNSRoot
        DomainMode = $context.Domain.DomainMode
        Controllers = @($controllers.HostName)
        PDC = $context.Server
        Dns = 'Passed'
        SysvolAndNetlogon = 'Passed'
        Replication = 'Passed'
        ManagedGroupPolicy = 'Passed'
    }
}

. (Join-Path $PSScriptRoot "PrivateAd.Operations.ps1")

Export-ModuleMember -Function Install-PrivateAdManagementTools, Install-PrivateAdForest, Add-PrivateAdController, Join-PrivateAdComputer,
    Initialize-PrivateAdLayout, New-PrivateAdUser, Enable-PrivateAdUser, Disable-PrivateAdUser,
    Set-PrivateAdMembership, New-PrivateAdFileShare, Export-PrivateAdPeerUsers, Test-PrivateAdHealth,
    Get-PrivateAdInventory, Install-PrivateAdChildDomain, Initialize-PrivateAdSite, New-PrivateAdGroup, New-PrivateAdComputer,
    New-PrivateAdManagedServiceAccount, New-PrivateAdLdapReader, Export-PrivateAdConnection, Test-PrivateAdLdaps,
    Backup-PrivateAdDomainController, Backup-PrivateAdGroupPolicy, Get-PrivateAdDeletedUser
