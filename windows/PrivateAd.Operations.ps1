function Get-PrivateAdInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Domain)
    $context = Get-PrivateAdContext $Domain
    $query = @{ Server = $context.Server; ErrorAction = 'Stop' }
    $forest = Get-ADForest @query
    $native = $context.Domain
    [pscustomobject]@{
        Forest = $forest.RootDomain
        ForestMode = $forest.ForestMode
        ForestDomains = @($forest.Domains)
        Domain = $native.DNSRoot
        DomainMode = $native.DomainMode
        Fsmo = [pscustomobject]@{
            Schema = $forest.SchemaMaster
            DomainNaming = $forest.DomainNamingMaster
            Pdc = $native.PDCEmulator
            Rid = $native.RIDMaster
            Infrastructure = $native.InfrastructureMaster
        }
        Controllers = @(Get-ADDomainController -Filter * @query |
            Select-Object HostName, Site, IPv4Address, IsReadOnly, IsGlobalCatalog, OperatingSystem)
        Sites = @(Get-ADReplicationSite -Filter * @query | Select-Object Name, DistinguishedName)
        SiteLinks = @(Get-ADReplicationSiteLink -Filter * @query |
            Select-Object Name, SitesIncluded, Cost, ReplicationFrequencyInMinutes)
        Subnets = @(Get-ADReplicationSubnet -Filter * @query | Select-Object Name, Site)
        Trusts = @(Get-ADTrust -Filter * @query | Select-Object Name, Direction, TrustType, SelectiveAuthentication)
        RecycleBinScopes = @((Get-ADOptionalFeature -Identity 'Recycle Bin Feature' @query).EnabledScopes)
        NamingContexts = @((Get-ADRootDSE @query).NamingContexts)
    }
}

function Install-PrivateAdChildDomain {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$ParentDomain,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$')][string]$Name,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{0,14}$')][string]$NetBios,
        [Parameter(Mandatory)][PSCredential]$Credential,
        [Security.SecureString]$DsrmPassword,
        [string]$Site,
        [switch]$Restart
    )
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($os.ProductType -ne 3 -or [int]$os.BuildNumber -lt 26100) {
        throw 'Use an unpromoted Windows Server 2025 or newer server.'
    }
    Assert-PrivateAdDns $ParentDomain
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Create the child domain $Name.$ParentDomain")) { return }
    if (-not $DsrmPassword) { $DsrmPassword = Read-Host 'New DSRM password for this DC' -AsSecureString }
    Install-WindowsFeature AD-Domain-Services -IncludeManagementTools -ErrorAction Stop | Out-Null
    Import-Module ADDSDeployment -ErrorAction Stop
    $promotion = @{
        ParentDomainName = $ParentDomain
        NewDomainName = $Name
        NewDomainNetbiosName = $NetBios
        DomainType = 'ChildDomain'
        DomainMode = 'Win2025'
        Credential = $Credential
        SafeModeAdministratorPassword = $DsrmPassword
        InstallDns = $true
        CreateDnsDelegation = $true
        NoRebootOnCompletion = -not $Restart
        ErrorAction = 'Stop'
    }
    if ($Site) { $promotion.SiteName = $Site }
    Test-ADDSDomainInstallation @promotion | Out-Host
    Install-ADDSDomain @promotion -Force
}

function Initialize-PrivateAdSite {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$')][string]$Name,
        [Parameter(Mandatory)][string]$SiteLink,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$Subnets
    )
    $context = Get-PrivateAdContext $Domain
    $query = @{ Server = $context.Server; ErrorAction = 'Stop' }
    $link = Get-ADReplicationSiteLink -Identity $SiteLink @query
    $site = Get-ADReplicationSite -Filter "Name -eq '$Name'" @query
    $plan = foreach ($cidr in ($Subnets | Sort-Object -Unique)) {
        $parts = $cidr -split '/'
        $network = $null
        if ($parts.Count -ne 2 -or $parts[0] -notmatch '^[0-9a-fA-F:.]+$' -or
            -not [Net.IPAddress]::TryParse($parts[0], [ref]$network) -or $parts[1] -notmatch '^\d{1,3}$') {
            throw "Invalid replication subnet $cidr."
        }
        $prefix = [int]$parts[1]
        $bytes = $network.GetAddressBytes()
        if ($prefix -gt $bytes.Length * 8) { throw "Invalid prefix on subnet $cidr." }
        for ($index = $prefix; $index -lt $bytes.Length * 8; $index++) {
            $octet = [int][Math]::Floor($index / 8)
            if ($bytes[$octet] -band (128 -shr ($index % 8))) { throw "Subnet $cidr has host bits set." }
        }
        $canonical = "$($network.IPAddressToString)/$prefix"
        $existing = Get-ADReplicationSubnet -Filter "Name -eq '$canonical'" @query
        if ($existing -and (-not $site -or $existing.Site -ine $site.DistinguishedName)) {
            throw "Subnet $canonical is already assigned elsewhere."
        }
        [pscustomobject]@{ Name = $canonical; Existing = [bool]$existing }
    }
    if (-not $PSCmdlet.ShouldProcess($Domain, "Create site $Name, link it to $SiteLink and assign subnets")) { return }
    if (-not $site) { $site = New-ADReplicationSite -Name $Name -PassThru @query }
    if ($site.DistinguishedName -notin $link.SitesIncluded) {
        Set-ADReplicationSiteLink -Identity $link -SitesIncluded @{ Add = $site.DistinguishedName } @query
    }
    foreach ($subnet in ($plan | Sort-Object Name -Unique)) {
        if (-not $subnet.Existing) {
            New-ADReplicationSubnet -Name $subnet.Name -Site $site.DistinguishedName @query
        }
    }
    Get-ADReplicationSite -Identity $site.DistinguishedName @query
}

function New-PrivateAdGroup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z][a-zA-Z0-9_-]{0,19}$')][string]$Name,
        [ValidateSet('Global', 'Universal', 'DomainLocal')][string]$Scope = 'Global'
    )
    $context = Get-PrivateAdContext $Domain
    if ($PSCmdlet.ShouldProcess($Name, "Create a $Scope AD security group")) {
        New-ADGroup -Name $Name -SamAccountName $Name -GroupScope $Scope -GroupCategory Security `
            -Path $context.Groups -Server $context.Server -PassThru -ErrorAction Stop
    }
}

function New-PrivateAdComputer {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{0,14}$')][string]$Name,
        [ValidateSet('Workstations','Servers')][string]$Role = 'Workstations'
    )
    $context = Get-PrivateAdContext $Domain
    if ($PSCmdlet.ShouldProcess($Name, "Prestage a computer object in $Role")) {
        New-ADComputer -Name $Name -SamAccountName ($Name + '$') -Enabled $false -Path $context.$Role `
            -Server $context.Server -PassThru -ErrorAction Stop
    }
}

function New-PrivateAdManagedServiceAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{0,14}$')][string]$Name,
        [Parameter(Mandatory)][string]$HostGroup
    )
    $context = Get-PrivateAdContext $Domain
    $query = @{ Server = $context.Server; ErrorAction = 'Stop' }
    $group = Get-PrivateAdManagedGroup $HostGroup $context
    $hosts = @(Get-ADGroupMember -Identity $group -Recursive @query)
    if (-not $hosts.Count -or @($hosts | Where-Object {
        $_.ObjectClass -ne 'computer' -or
        -not $_.DistinguishedName.EndsWith(",$($context.Servers)", [StringComparison]::OrdinalIgnoreCase)
    }).Count) { throw 'The gMSA retrieval group must contain only approved member server computer accounts.' }
    if ($PSCmdlet.ShouldProcess($Name, "Create a gMSA limited to host group $HostGroup")) {
        New-ADServiceAccount -Name $Name -DNSHostName "$Name.$($context.Domain.DNSRoot)" -Enabled $true `
            -PrincipalsAllowedToRetrieveManagedPassword $group -Path $context.ServiceAccounts -PassThru @query
    }
}

function New-PrivateAdLdapReader {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9_-]{0,19}$')][string]$User,
        [Parameter(Mandatory)][Security.SecureString]$Password
    )
    $context = Get-PrivateAdContext $Domain
    if ($PSCmdlet.ShouldProcess($User, 'Create an unprivileged LDAPS service identity')) {
        New-ADUser -Name $User -SamAccountName $User -UserPrincipalName "$User@$($context.Domain.DNSRoot)" `
            -Path $context.ServiceAccounts -Description 'Private Directory read-only LDAP bind' `
            -AccountPassword $Password -Enabled $true -AccountNotDelegated $true -Server $context.Server `
            -PassThru -ErrorAction Stop | Select-Object SamAccountName, DistinguishedName, SID, Enabled
    }
}

function Export-PrivateAdConnection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][string]$BindUser,
        [Parameter(Mandatory)][string]$CaBundlePath,
        [hashtable]$GroupMapping = @{ staff = 'PD-Staff'; readers = 'PD-FileReaders'; editors = 'PD-FileEditors'; blocked = 'PD-FileDeny' }
    )
    $context = Get-PrivateAdContext $Domain
    $user = Get-ADUser -Identity $BindUser -Properties AccountNotDelegated -Server $context.Server -ErrorAction Stop
    if (-not $user.Enabled -or -not $user.AccountNotDelegated -or
        -not $user.DistinguishedName.EndsWith(",$($context.ServiceAccounts)", [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Select an enabled, non-delegable account in the managed ServiceAccounts OU.'
    }
    $groups = [ordered]@{}
    foreach ($slug in ($GroupMapping.Keys | Sort-Object)) {
        if ($slug -cnotmatch '^[a-z][a-z0-9_-]{0,47}$') { throw "Invalid peer group name $slug." }
        $groups[$slug] = (Get-PrivateAdManagedGroup $GroupMapping[$slug] $context).SID.Value
    }
    [ordered]@{
        host = $context.Server.ToLowerInvariant()
        bind_dn = $user.DistinguishedName
        people_dn = $context.People
        ca_sha256 = (Get-FileHash -LiteralPath $CaBundlePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        group_sids = $groups
    } | ConvertTo-Json -Depth 4
}

function Test-PrivateAdLdaps {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [string]$Server
    )
    $context = Get-PrivateAdContext $Domain
    if (-not $Server) { $Server = $context.Server }
    $dc = Get-ADDomainController -Identity $Server -Server $context.Server -ErrorAction Stop
    Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop
    $identifier = [System.DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($dc.HostName, 636, $true, $false)
    $connection = [System.DirectoryServices.Protocols.LdapConnection]::new($identifier)
    try {
        $connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Kerberos
        $connection.Timeout = [TimeSpan]::FromSeconds(8)
        $connection.SessionOptions.ProtocolVersion = 3
        $connection.SessionOptions.SecureSocketLayer = $true
        $connection.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
        $connection.Bind()
        $attributes = @('defaultNamingContext', 'dnsHostName', 'isGlobalCatalogReady')
        $request = [System.DirectoryServices.Protocols.SearchRequest]::new(
            '', '(objectClass=*)', [System.DirectoryServices.Protocols.SearchScope]::Base, [string[]]$attributes)
        $response = $connection.SendRequest($request)
        if ($response.Entries.Count -ne 1) { throw 'LDAPS returned an unexpected RootDSE response.' }
        $namingContext = $response.Entries[0].Attributes['defaultNamingContext']
        if (-not $namingContext -or $namingContext.GetValues([string])[0] -ine $context.Domain.DistinguishedName) {
            throw 'LDAPS returned an unexpected AD naming context.'
        }
        [pscustomobject]@{ Server = $dc.HostName; Port = 636; Kerberos = 'Passed'; Domain = $Domain }
    } finally {
        $connection.Dispose()
    }
}

function Backup-PrivateAdDomainController {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z]:$')][string]$BackupVolume)
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    if ($system.DomainRole -lt 4 -or $BackupVolume -ieq $env:SystemDrive) {
        throw 'Run on a DC, with a dedicated backup volume.'
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Back up AD system state to $BackupVolume")) { return }
    Install-WindowsFeature Windows-Server-Backup -ErrorAction Stop | Out-Null
    & wbadmin.exe start systemstatebackup "-backuptarget:$BackupVolume" -quiet
    if ($LASTEXITCODE -ne 0) { throw "Windows Server Backup failed with exit code $LASTEXITCODE." }
    & wbadmin.exe get versions "-backuptarget:$BackupVolume"
    if ($LASTEXITCODE -ne 0) { throw "Could not enumerate backups on $BackupVolume." }
}

function Backup-PrivateAdGroupPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Domain, [Parameter(Mandatory)][string]$Path)
    $context = Get-PrivateAdContext $Domain
    $destination = Get-Item -LiteralPath $Path -ErrorAction Stop
    if (-not $destination.PSIsContainer) { throw 'The GPO backup destination must be a directory.' }
    Import-Module GroupPolicy -ErrorAction Stop
    if ($PSCmdlet.ShouldProcess($Domain, "Back up GPOs to $($destination.FullName)")) {
        Backup-GPO -All -Path $destination.FullName -Domain $context.Domain.DNSRoot `
            -Server $context.Server -ErrorAction Stop
    }
}

function Get-PrivateAdDeletedUser {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Domain)
    $context = Get-PrivateAdContext $Domain
    $properties = @('lastKnownParent', 'msDS-LastKnownRDN', 'isRecycled', 'whenChanged')
    Get-ADObject -LDAPFilter '(&(isDeleted=TRUE)(objectClass=user)(!(objectClass=computer)))' `
        -IncludeDeletedObjects -SearchBase "CN=Deleted Objects,$($context.Domain.DistinguishedName)" `
        -Properties $properties -Server $context.Server -ErrorAction Stop |
        Where-Object { $_.lastKnownParent -ieq $context.People -and -not $_.isRecycled } |
        Select-Object ObjectGUID, 'msDS-LastKnownRDN', lastKnownParent, whenChanged
}
