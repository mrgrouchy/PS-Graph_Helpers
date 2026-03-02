#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Applications, Microsoft.Graph.Identity.SignIns

<#
.SYNOPSIS
    Graph API helper functions for Entra ID administration.

.DESCRIPTION
    A collection of reusable functions for common Entra ID operations via Microsoft Graph.
    Covers: Auth, Users, Groups, Service Principals, App Registrations, Conditional Access,
    Roles, Licenses, Audit Logs, MFA/Auth Methods, Guest/B2B, Identity Protection,
    PIM, and OAuth2 App Consent.

.NOTES
    Required modules:
        Install-Module Microsoft.Graph -Scope CurrentUser

    Recommended scopes (adjust to least-privilege for your use case):
        User.Read.All, User.ReadWrite.All
        Group.Read.All, Group.ReadWrite.All
        Directory.Read.All, Directory.ReadWrite.All
        Application.Read.All
        Policy.Read.All
        AuditLog.Read.All
        RoleManagement.Read.Directory
        RoleManagement.Read.All
        UserAuthenticationMethod.Read.All
        IdentityRiskyUser.Read.All
        IdentityRiskEvent.Read.All
        PrivilegedAccess.Read.AzureAD
#>

#region ─── AUTHENTICATION ────────────────────────────────────────────────────

function Connect-GraphEntra {
    <#
    .SYNOPSIS
        Connect to Microsoft Graph with common Entra ID scopes.
    .PARAMETER TenantId
        Optional. Target tenant ID for cross-tenant or app-only auth.
    .PARAMETER ClientId
        Optional. App registration client ID for app-only auth.
    .PARAMETER CertificateThumbprint
        Optional. Certificate thumbprint for app-only auth.
    .PARAMETER Scopes
        Override default scopes. Defaults to a broad Entra ID read/write set.
    .EXAMPLE
        Connect-GraphEntra
        Connect-GraphEntra -TenantId "contoso.onmicrosoft.com" -ClientId "..." -CertificateThumbprint "..."
    #>
    [CmdletBinding()]
    param(
        [string]$TenantId,
        [string]$ClientId,
        [string]$CertificateThumbprint,
        [string[]]$Scopes = @(
            'User.Read.All',
            'User.ReadWrite.All',
            'Group.Read.All',
            'Group.ReadWrite.All',
            'Directory.Read.All',
            'Application.Read.All',
            'Policy.Read.All',
            'AuditLog.Read.All',
            'RoleManagement.Read.Directory',
            'RoleManagement.Read.All',
            'UserAuthenticationMethod.Read.All',
            'IdentityRiskyUser.Read.All',
            'IdentityRiskEvent.Read.All',
            'PrivilegedAccess.Read.AzureAD'
        )
    )

    $params = @{}

    if ($TenantId)                { $params['TenantId']               = $TenantId }
    if ($ClientId)                { $params['ClientId']               = $ClientId }
    if ($CertificateThumbprint)   { $params['CertificateThumbprint']  = $CertificateThumbprint }

    if ($ClientId -and $CertificateThumbprint) {
        # App-only (no Scopes param needed)
        Connect-MgGraph @params -NoWelcome
    } else {
        Connect-MgGraph @params -Scopes $Scopes -NoWelcome
    }

    $ctx = Get-MgContext
    Write-Host "✓ Connected to tenant: $($ctx.TenantId) as $($ctx.Account)" -ForegroundColor Green
}

function Get-GraphContext {
    <#
    .SYNOPSIS
        Show current Graph connection context.
    #>
    $ctx = Get-MgContext
    if (-not $ctx) { Write-Warning "Not connected. Run Connect-GraphEntra first."; return }
    [PSCustomObject]@{
        TenantId    = $ctx.TenantId
        Account     = $ctx.Account
        AuthType    = $ctx.AuthType
        Scopes      = $ctx.Scopes -join ', '
        Environment = $ctx.Environment
    }
}

#endregion

#region ─── USERS ─────────────────────────────────────────────────────────────

function Get-EntraUser {
    <#
    .SYNOPSIS
        Get one or more Entra ID users with useful properties pre-selected.
    .PARAMETER UserPrincipalName
        UPN or Object ID of a specific user.
    .PARAMETER SearchDisplayName
        Partial display name to search for.
    .PARAMETER All
        Return all users in the tenant.
    .PARAMETER Select
        Override default selected properties.
    .EXAMPLE
        Get-EntraUser -UserPrincipalName john@contoso.com
        Get-EntraUser -SearchDisplayName "Smith"
        Get-EntraUser -All | Export-Csv users.csv -NoTypeInformation
    #>
    [CmdletBinding(DefaultParameterSetName = 'ByUPN')]
    param(
        [Parameter(ParameterSetName = 'ByUPN')]
        [string]$UserPrincipalName,

        [Parameter(ParameterSetName = 'Search')]
        [string]$SearchDisplayName,

        [Parameter(ParameterSetName = 'All')]
        [switch]$All,

        [string[]]$Select = @(
            'id','displayName','userPrincipalName','mail','jobTitle',
            'department','officeLocation','accountEnabled',
            'createdDateTime','lastPasswordChangeDateTime',
            'assignedLicenses','usageLocation','userType','onPremisesSyncEnabled'
        )
    )

    $selectStr = $Select -join ','

    switch ($PSCmdlet.ParameterSetName) {
        'ByUPN' {
            if (-not $UserPrincipalName) { Write-Warning "Specify -UserPrincipalName, -SearchDisplayName, or -All"; return }
            Get-MgUser -UserId $UserPrincipalName -Property $selectStr
        }
        'Search' {
            Get-MgUser -Filter "startswith(displayName,'$SearchDisplayName')" -Property $selectStr -All
        }
        'All' {
            Get-MgUser -Property $selectStr -All
        }
    }
}

function Get-EntraUserSignInActivity {
    <#
    .SYNOPSIS
        Get last sign-in date for a user (requires AuditLog.Read.All).
    .PARAMETER UserPrincipalName
        UPN or Object ID of the user.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$UserPrincipalName
    )

    $user = Get-MgUser -UserId $UserPrincipalName -Property 'id,displayName,userPrincipalName,signInActivity'
    [PSCustomObject]@{
        DisplayName              = $user.DisplayName
        UserPrincipalName        = $user.UserPrincipalName
        LastSignInDateTime       = $user.SignInActivity.LastSignInDateTime
        LastNonInteractiveSignIn = $user.SignInActivity.LastNonInteractiveSignInDateTime
    }
}

function Get-StaleEntraUsers {
    <#
    .SYNOPSIS
        Find users who have not signed in within N days.
    .PARAMETER DaysInactive
        Number of days of inactivity threshold. Default: 90.
    .PARAMETER ExcludeDisabled
        Skip already-disabled accounts.
    #>
    [CmdletBinding()]
    param(
        [int]$DaysInactive = 90,
        [switch]$ExcludeDisabled
    )

    $cutoff = (Get-Date).AddDays(-$DaysInactive).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $filter  = "signInActivity/lastSignInDateTime le $cutoff"
    if ($ExcludeDisabled) { $filter += " and accountEnabled eq true" }

    Get-MgUser -Filter $filter `
        -Property 'id,displayName,userPrincipalName,accountEnabled,signInActivity' `
        -All |
    Select-Object DisplayName, UserPrincipalName, AccountEnabled,
        @{N='LastSignIn'; E={ $_.SignInActivity.LastSignInDateTime }}
}

function New-EntraUser {
    <#
    .SYNOPSIS
        Create a new Entra ID user.
    .EXAMPLE
        New-EntraUser -DisplayName "Jane Doe" -UPN "jane@contoso.com" -Password "TempP@ss1!" -Department "IT"
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$DisplayName,
        [Parameter(Mandatory)] [string]$UPN,
        [Parameter(Mandatory)] [string]$Password,
        [string]$FirstName,
        [string]$LastName,
        [string]$JobTitle,
        [string]$Department,
        [string]$UsageLocation = 'GB',
        [switch]$ForceChangePassword
    )

    $body = @{
        DisplayName       = $DisplayName
        UserPrincipalName = $UPN
        AccountEnabled    = $true
        UsageLocation     = $UsageLocation
        PasswordProfile   = @{
            Password                      = $Password
            ForceChangePasswordNextSignIn = $ForceChangePassword.IsPresent
        }
    }

    if ($FirstName)   { $body['GivenName']  = $FirstName }
    if ($LastName)    { $body['Surname']    = $LastName }
    if ($JobTitle)    { $body['JobTitle']   = $JobTitle }
    if ($Department)  { $body['Department'] = $Department }

    if ($PSCmdlet.ShouldProcess($UPN, 'Create Entra ID user')) {
        New-MgUser -BodyParameter $body
    }
}

function Set-EntraUserEnabled {
    <#
    .SYNOPSIS
        Enable or disable an Entra ID user account.
    .EXAMPLE
        Set-EntraUserEnabled -UserPrincipalName john@contoso.com -Enabled $false
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$UserPrincipalName,
        [Parameter(Mandatory)] [bool]$Enabled
    )

    if ($PSCmdlet.ShouldProcess($UserPrincipalName, ($Enabled ? 'Enable' : 'Disable') + ' user')) {
        Update-MgUser -UserId $UserPrincipalName -AccountEnabled $Enabled
        Write-Host "✓ $UserPrincipalName accountEnabled set to $Enabled" -ForegroundColor Green
    }
}

#endregion

#region ─── GROUPS ────────────────────────────────────────────────────────────

function Get-EntraGroup {
    <#
    .SYNOPSIS
        Get Entra ID groups by name search or all groups.
    .EXAMPLE
        Get-EntraGroup -SearchDisplayName "IT-"
        Get-EntraGroup -All
    #>
    [CmdletBinding(DefaultParameterSetName = 'Search')]
    param(
        [Parameter(ParameterSetName = 'Search')]
        [string]$SearchDisplayName,

        [Parameter(ParameterSetName = 'All')]
        [switch]$All,

        [string]$GroupId
    )

    $select = 'id,displayName,description,groupTypes,mailEnabled,securityEnabled,membershipRule,onPremisesSyncEnabled,createdDateTime'

    if ($GroupId) {
        return Get-MgGroup -GroupId $GroupId -Property $select
    }

    switch ($PSCmdlet.ParameterSetName) {
        'Search' {
            if (-not $SearchDisplayName) { Write-Warning "Specify -SearchDisplayName, -GroupId, or -All"; return }
            Get-MgGroup -Filter "startswith(displayName,'$SearchDisplayName')" -Property $select -All
        }
        'All' {
            Get-MgGroup -Property $select -All
        }
    }
}

function Get-EntraGroupMembers {
    <#
    .SYNOPSIS
        Get members of an Entra ID group.
    .PARAMETER GroupId
        Object ID of the group.
    .PARAMETER GroupDisplayName
        Display name (exact) of the group. Alternative to GroupId.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ParameterSetName = 'ById',   Mandatory)] [string]$GroupId,
        [Parameter(ParameterSetName = 'ByName', Mandatory)] [string]$GroupDisplayName
    )

    if ($GroupDisplayName) {
        $group   = Get-MgGroup -Filter "displayName eq '$GroupDisplayName'" -Top 1
        $GroupId = $group.Id
    }

    Get-MgGroupMember -GroupId $GroupId -All |
        ForEach-Object {
            Get-MgUser -UserId $_.Id -Property 'id,displayName,userPrincipalName,accountEnabled' -ErrorAction SilentlyContinue
        }
}

function Add-EntraGroupMember {
    <#
    .SYNOPSIS
        Add a user to an Entra ID group.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$GroupId,
        [Parameter(Mandatory)] [string]$UserId
    )

    if ($PSCmdlet.ShouldProcess("$UserId → $GroupId", 'Add group member')) {
        New-MgGroupMember -GroupId $GroupId -DirectoryObjectId $UserId
        Write-Host "✓ Added $UserId to group $GroupId" -ForegroundColor Green
    }
}

function Remove-EntraGroupMember {
    <#
    .SYNOPSIS
        Remove a user from an Entra ID group.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$GroupId,
        [Parameter(Mandatory)] [string]$UserId
    )

    if ($PSCmdlet.ShouldProcess("$UserId from $GroupId", 'Remove group member')) {
        Remove-MgGroupMemberByRef -GroupId $GroupId -DirectoryObjectId $UserId
        Write-Host "✓ Removed $UserId from group $GroupId" -ForegroundColor Green
    }
}

#endregion

#region ─── SERVICE PRINCIPALS & APP REGISTRATIONS ───────────────────────────

function Get-EntraServicePrincipal {
    <#
    .SYNOPSIS
        Find service principals by display name.
    .EXAMPLE
        Get-EntraServicePrincipal -DisplayName "Salesforce"
    #>
    [CmdletBinding()]
    param(
        [string]$DisplayName,
        [string]$AppId,
        [switch]$All
    )

    $select = 'id,appId,displayName,servicePrincipalType,accountEnabled,createdDateTime,appRoles,oauth2PermissionScopes'

    if ($AppId) {
        return Get-MgServicePrincipal -Filter "appId eq '$AppId'" -Property $select
    }
    if ($DisplayName) {
        return Get-MgServicePrincipal -Filter "startswith(displayName,'$DisplayName')" -Property $select -All
    }
    if ($All) {
        return Get-MgServicePrincipal -Property $select -All
    }

    Write-Warning "Specify -DisplayName, -AppId, or -All"
}

function Get-EntraAppRegistration {
    <#
    .SYNOPSIS
        List app registrations with expiring credentials flagged.
    .PARAMETER ExpiringWithinDays
        Flag apps with secrets/certs expiring within N days. Default: 30.
    #>
    [CmdletBinding()]
    param(
        [string]$DisplayName,
        [int]$ExpiringWithinDays = 30,
        [switch]$All
    )

    $select = 'id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials,requiredResourceAccess'
    $apps   = if ($DisplayName) {
        Get-MgApplication -Filter "startswith(displayName,'$DisplayName')" -Property $select -All
    } else {
        Get-MgApplication -Property $select -All
    }

    $threshold = (Get-Date).AddDays($ExpiringWithinDays)

    $apps | ForEach-Object {
        $app = $_
        $expiringSecrets = $app.PasswordCredentials | Where-Object { $_.EndDateTime -lt $threshold }
        $expiringCerts   = $app.KeyCredentials      | Where-Object { $_.EndDateTime -lt $threshold }

        [PSCustomObject]@{
            DisplayName      = $app.DisplayName
            AppId            = $app.AppId
            ObjectId         = $app.Id
            CreatedDateTime  = $app.CreatedDateTime
            ExpiringSecrets  = ($expiringSecrets | Measure-Object).Count
            ExpiringCerts    = ($expiringCerts   | Measure-Object).Count
            NearestExpiry    = ($app.PasswordCredentials + $app.KeyCredentials |
                                    Sort-Object EndDateTime | Select-Object -First 1).EndDateTime
        }
    }
}

#endregion

#region ─── ROLES ─────────────────────────────────────────────────────────────

function Get-EntraRoleMembers {
    <#
    .SYNOPSIS
        Get members of an Entra ID directory role by role name.
    .EXAMPLE
        Get-EntraRoleMembers -RoleName "Global Administrator"
        Get-EntraRoleMembers -RoleName "User Administrator"
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RoleName
    )

    $role = Get-MgDirectoryRole -Filter "displayName eq '$RoleName'"
    if (-not $role) {
        # Role may not be activated yet — find from template
        $template = Get-MgDirectoryRoleTemplate | Where-Object { $_.DisplayName -eq $RoleName }
        if (-not $template) { Write-Warning "Role '$RoleName' not found."; return }
        Enable-MgDirectoryRole -RoleTemplateId $template.Id | Out-Null
        $role = Get-MgDirectoryRole -Filter "displayName eq '$RoleName'"
    }

    Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id -All |
        ForEach-Object {
            Get-MgUser -UserId $_.Id -Property 'id,displayName,userPrincipalName,accountEnabled' -ErrorAction SilentlyContinue
        }
}

function Get-EntraUserRoles {
    <#
    .SYNOPSIS
        Get all directory roles assigned to a specific user.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$UserPrincipalName
    )

    $user = Get-MgUser -UserId $UserPrincipalName -Property 'id,displayName,userPrincipalName'

    Get-MgUserMemberOf -UserId $user.Id -All |
        Where-Object { $_.'@odata.type' -eq '#microsoft.graph.directoryRole' } |
        ForEach-Object {
            [PSCustomObject]@{
                User     = $user.UserPrincipalName
                RoleName = $_.AdditionalProperties['displayName']
                RoleId   = $_.Id
            }
        }
}

function Get-EntraPrivilegedUsers {
    <#
    .SYNOPSIS
        Report on all users holding privileged Entra ID roles.
    #>
    $privilegedRoles = @(
        'Global Administrator',
        'Privileged Role Administrator',
        'Security Administrator',
        'Exchange Administrator',
        'SharePoint Administrator',
        'User Administrator',
        'Helpdesk Administrator',
        'Conditional Access Administrator',
        'Application Administrator',
        'Cloud Application Administrator'
    )

    $results = foreach ($roleName in $privilegedRoles) {
        $role = Get-MgDirectoryRole -Filter "displayName eq '$roleName'" -ErrorAction SilentlyContinue
        if (-not $role) { continue }

        $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id -All -ErrorAction SilentlyContinue
        foreach ($m in $members) {
            $user = Get-MgUser -UserId $m.Id -Property 'displayName,userPrincipalName,accountEnabled' -ErrorAction SilentlyContinue
            if ($user) {
                [PSCustomObject]@{
                    Role              = $roleName
                    DisplayName       = $user.DisplayName
                    UserPrincipalName = $user.UserPrincipalName
                    AccountEnabled    = $user.AccountEnabled
                }
            }
        }
    }

    $results | Sort-Object Role, UserPrincipalName
}

#endregion

#region ─── LICENSES ──────────────────────────────────────────────────────────

function Get-EntraTenantLicenses {
    <#
    .SYNOPSIS
        Show all subscribed SKUs with consumed vs total units.
    #>
    Get-MgSubscribedSku -All |
        Select-Object SkuPartNumber,
            @{N='Total';    E={ $_.PrepaidUnits.Enabled }},
            @{N='Consumed'; E={ $_.ConsumedUnits }},
            @{N='Available';E={ $_.PrepaidUnits.Enabled - $_.ConsumedUnits }},
            CapabilityStatus |
        Sort-Object SkuPartNumber
}

function Get-EntraUsersWithoutLicense {
    <#
    .SYNOPSIS
        Find enabled users with no assigned licenses.
    #>
    Get-MgUser -Filter 'accountEnabled eq true' `
        -Property 'id,displayName,userPrincipalName,assignedLicenses,userType' -All |
        Where-Object { $_.AssignedLicenses.Count -eq 0 -and $_.UserType -eq 'Member' } |
        Select-Object DisplayName, UserPrincipalName
}

#endregion

#region ─── MFA / AUTH METHODS ───────────────────────────────────────────────

function Get-EntraUserAuthMethods {
    <#
    .SYNOPSIS
        Get registered authentication methods for a user.
    .EXAMPLE
        Get-EntraUserAuthMethods -UserPrincipalName john@contoso.com
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$UserPrincipalName
    )

    $methods = Get-MgUserAuthenticationMethod -UserId $UserPrincipalName -All
    $methods | ForEach-Object {
        [PSCustomObject]@{
            MethodType = $_.AdditionalProperties['@odata.type'] -replace '#microsoft.graph.', ''
            Id         = $_.Id
            Detail     = ($_.AdditionalProperties | ConvertTo-Json -Compress)
        }
    }
}

function Get-EntraUsersWithoutMFA {
    <#
    .SYNOPSIS
        Report on enabled users with no MFA methods registered.
        Note: Can be slow on large tenants; consider filtering by group/department.
    .PARAMETER LimitTo
        Process only the first N users (for testing). Default: all.
    #>
    [CmdletBinding()]
    param(
        [int]$LimitTo = 0
    )

    $users = Get-MgUser -Filter 'accountEnabled eq true' `
        -Property 'id,displayName,userPrincipalName,userType' -All |
        Where-Object { $_.UserType -eq 'Member' }

    if ($LimitTo -gt 0) { $users = $users | Select-Object -First $LimitTo }

    $noMfa = foreach ($user in $users) {
        $methods = Get-MgUserAuthenticationMethod -UserId $user.Id -All -ErrorAction SilentlyContinue
        # Filter out the default password method
        $mfaMethods = $methods | Where-Object {
            $_.AdditionalProperties['@odata.type'] -notmatch 'password'
        }
        if ($mfaMethods.Count -eq 0) {
            [PSCustomObject]@{
                DisplayName       = $user.DisplayName
                UserPrincipalName = $user.UserPrincipalName
            }
        }
    }

    $noMfa
}

#endregion

#region ─── CONDITIONAL ACCESS ───────────────────────────────────────────────

function Get-EntraConditionalAccessPolicies {
    <#
    .SYNOPSIS
        List all Conditional Access policies with their state.
    #>
    Get-MgIdentityConditionalAccessPolicy -All |
        Select-Object DisplayName, State, Id,
            @{N='IncludeUsers';  E={ $_.Conditions.Users.IncludeUsers -join ',' }},
            @{N='ExcludeGroups'; E={ $_.Conditions.Users.ExcludeGroups -join ',' }},
            @{N='IncludeApps';   E={ $_.Conditions.Applications.IncludeApplications -join ',' }},
            @{N='GrantControls'; E={ $_.GrantControls.BuiltInControls -join ',' }} |
        Sort-Object State, DisplayName
}

#endregion

#region ─── AUDIT LOGS ────────────────────────────────────────────────────────

function Get-EntraAuditLogs {
    <#
    .SYNOPSIS
        Query Entra ID audit logs with common filters.
    .PARAMETER Activity
        Filter by activity display name (e.g. "Reset password", "Add member to group").
    .PARAMETER TargetUPN
        Filter logs targeting a specific user UPN.
    .PARAMETER Hours
        How many hours back to search. Default: 24.
    .EXAMPLE
        Get-EntraAuditLogs -Activity "Reset password" -Hours 48
        Get-EntraAuditLogs -TargetUPN john@contoso.com
    #>
    [CmdletBinding()]
    param(
        [string]$Activity,
        [string]$TargetUPN,
        [int]$Hours = 24,
        [int]$Top   = 100
    )

    $since  = (Get-Date).ToUniversalTime().AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $filter = "activityDateTime ge $since"

    if ($Activity)  { $filter += " and activityDisplayName eq '$Activity'" }
    if ($TargetUPN) { $filter += " and targetResources/any(t:t/userPrincipalName eq '$TargetUPN')" }

    Get-MgAuditLogDirectoryAudit -Filter $filter -Top $Top -All |
        Select-Object ActivityDateTime, ActivityDisplayName, Result,
            @{N='InitiatedBy'; E={ $_.InitiatedBy.User.UserPrincipalName ?? $_.InitiatedBy.App.DisplayName }},
            @{N='TargetUser';  E={ ($_.TargetResources | Select-Object -First 1).UserPrincipalName }},
            @{N='TargetName';  E={ ($_.TargetResources | Select-Object -First 1).DisplayName }} |
        Sort-Object ActivityDateTime -Descending
}

function Get-EntraSignInLogs {
    <#
    .SYNOPSIS
        Query sign-in logs for a user or time window.
    .PARAMETER UserPrincipalName
        Filter by specific user.
    .PARAMETER Hours
        How many hours back to search. Default: 24.
    .PARAMETER FailuresOnly
        Return only failed sign-ins.
    .EXAMPLE
        Get-EntraSignInLogs -UserPrincipalName john@contoso.com -Hours 72
        Get-EntraSignInLogs -FailuresOnly -Hours 4
    #>
    [CmdletBinding()]
    param(
        [string]$UserPrincipalName,
        [int]$Hours         = 24,
        [switch]$FailuresOnly,
        [int]$Top           = 200
    )

    $since  = (Get-Date).ToUniversalTime().AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $filter = "createdDateTime ge $since"

    if ($UserPrincipalName) { $filter += " and userPrincipalName eq '$UserPrincipalName'" }
    if ($FailuresOnly)      { $filter += " and status/errorCode ne 0" }

    Get-MgAuditLogSignIn -Filter $filter -Top $Top -All |
        Select-Object CreatedDateTime, UserPrincipalName, AppDisplayName,
            @{N='Status';       E={ if ($_.Status.ErrorCode -eq 0) { 'Success' } else { "Fail ($($_.Status.ErrorCode))" } }},
            @{N='FailureReason';E={ $_.Status.FailureReason }},
            @{N='Location';     E={ "$($_.Location.City), $($_.Location.CountryOrRegion)" }},
            @{N='IPAddress';    E={ $_.IpAddress }},
            @{N='ClientApp';    E={ $_.ClientAppUsed }},
            @{N='Conditional';  E={ $_.ConditionalAccessStatus }} |
        Sort-Object CreatedDateTime -Descending
}

#endregion

#region ─── GUEST / B2B ──────────────────────────────────────────────────────

function Get-EntraGuestUsers {
    <#
    .SYNOPSIS
        List all guest (B2B) users with invite status and source domain.
    .PARAMETER InviteStatus
        Filter by invite state: Accepted, PendingAcceptance, or All (default).
    .EXAMPLE
        Get-EntraGuestUsers
        Get-EntraGuestUsers -InviteStatus PendingAcceptance
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Accepted','PendingAcceptance','All')]
        [string]$InviteStatus = 'All'
    )

    $guests = Get-MgUser -Filter "userType eq 'Guest'" `
        -Property 'id,displayName,userPrincipalName,mail,createdDateTime,signInActivity,externalUserState,externalUserStateChangeDateTime' `
        -All

    if ($InviteStatus -ne 'All') {
        $guests = $guests | Where-Object { $_.ExternalUserState -eq $InviteStatus }
    }

    $guests | ForEach-Object {
        # Extract home domain from UPN (guests use format alias_domain.com#EXT#@tenant.onmicrosoft.com)
        $homeDomain = if ($_.UserPrincipalName -match '^.+_(.+)#EXT#') { $Matches[1] -replace '_','.' } else { $_.Mail -replace '^.+@','' }

        [PSCustomObject]@{
            DisplayName       = $_.DisplayName
            Mail              = $_.Mail
            HomeDomain        = $homeDomain
            InviteStatus      = $_.ExternalUserState
            InviteChanged     = $_.ExternalUserStateChangeDateTime
            CreatedDateTime   = $_.CreatedDateTime
            LastSignIn        = $_.SignInActivity.LastSignInDateTime
        }
    } | Sort-Object HomeDomain, DisplayName
}

function Get-StaleGuests {
    <#
    .SYNOPSIS
        Find guest users who have not signed in within N days.
        Includes guests who accepted but never signed in.
    .PARAMETER DaysInactive
        Inactivity threshold in days. Default: 90.
    .PARAMETER IncludeNeverSignedIn
        Also return guests who accepted the invite but have never signed in.
    .EXAMPLE
        Get-StaleGuests -DaysInactive 60
        Get-StaleGuests -IncludeNeverSignedIn | Export-EntraReport -Name "StaleGuests"
    #>
    [CmdletBinding()]
    param(
        [int]$DaysInactive = 90,
        [switch]$IncludeNeverSignedIn
    )

    $cutoff = (Get-Date).AddDays(-$DaysInactive)

    $guests = Get-MgUser -Filter "userType eq 'Guest'" `
        -Property 'id,displayName,userPrincipalName,mail,accountEnabled,createdDateTime,signInActivity,externalUserState' `
        -All

    $guests | ForEach-Object {
        $lastSignIn = $_.SignInActivity.LastSignInDateTime
        $isStale    = $false

        if ($null -eq $lastSignIn -and $IncludeNeverSignedIn -and $_.ExternalUserState -eq 'Accepted') {
            $isStale = $true
        } elseif ($null -ne $lastSignIn -and ([datetime]$lastSignIn) -lt $cutoff) {
            $isStale = $true
        }

        if ($isStale) {
            $homeDomain = if ($_.UserPrincipalName -match '^.+_(.+)#EXT#') { $Matches[1] -replace '_','.' } else { $_.Mail -replace '^.+@','' }
            [PSCustomObject]@{
                DisplayName       = $_.DisplayName
                Mail              = $_.Mail
                HomeDomain        = $homeDomain
                AccountEnabled    = $_.AccountEnabled
                InviteStatus      = $_.ExternalUserState
                LastSignIn        = $lastSignIn ?? 'Never'
                CreatedDateTime   = $_.CreatedDateTime
                ObjectId          = $_.Id
            }
        }
    } | Sort-Object LastSignIn
}

function Remove-EntraGuestUser {
    <#
    .SYNOPSIS
        Remove a guest user. Requires explicit confirmation or -Force.
    .EXAMPLE
        Remove-EntraGuestUser -UserId "abc123"
        Get-StaleGuests -DaysInactive 180 | ForEach-Object { Remove-EntraGuestUser -UserId $_.ObjectId -WhatIf }
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]$UserId,
        [switch]$Force
    )

    process {
        $user = Get-MgUser -UserId $UserId -Property 'displayName,userPrincipalName,userType' -ErrorAction SilentlyContinue
        if (-not $user) { Write-Warning "User $UserId not found."; return }
        if ($user.UserType -ne 'Guest') { Write-Warning "$($user.UserPrincipalName) is not a guest account. Skipping."; return }

        if ($Force -or $PSCmdlet.ShouldProcess($user.UserPrincipalName, 'Remove guest user')) {
            Remove-MgUser -UserId $UserId
            Write-Host "✓ Removed guest: $($user.DisplayName) ($($user.UserPrincipalName))" -ForegroundColor Green
        }
    }
}

#endregion

#region ─── IDENTITY PROTECTION ──────────────────────────────────────────────

function Get-EntraRiskyUsers {
    <#
    .SYNOPSIS
        Get users flagged as at-risk by Entra ID Protection.
        Requires IdentityRiskyUser.Read.All and P2 licence on tenant.
    .PARAMETER RiskLevel
        Filter by risk level: low, medium, high, hidden, none, unknownFutureValue. Default: all.
    .PARAMETER RiskState
        Filter by state: atRisk, confirmedCompromised, remediated, dismissed, none. Default: atRisk.
    .EXAMPLE
        Get-EntraRiskyUsers
        Get-EntraRiskyUsers -RiskLevel high
        Get-EntraRiskyUsers -RiskState confirmedCompromised
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('low','medium','high','hidden','none','unknownFutureValue','')]
        [string]$RiskLevel = '',

        [ValidateSet('atRisk','confirmedCompromised','remediated','dismissed','none','')]
        [string]$RiskState = 'atRisk'
    )

    $filters = @()
    if ($RiskLevel) { $filters += "riskLevel eq '$RiskLevel'" }
    if ($RiskState) { $filters += "riskState eq '$RiskState'" }
    $filter = $filters -join ' and '

    $params = @{ All = $true }
    if ($filter) { $params['Filter'] = $filter }

    Get-MgRiskyUser @params |
        Select-Object UserDisplayName, UserPrincipalName, RiskLevel, RiskState,
            RiskDetail, RiskLastUpdatedDateTime, Id |
        Sort-Object RiskLevel, RiskLastUpdatedDateTime -Descending
}

function Get-EntraRiskDetections {
    <#
    .SYNOPSIS
        Get recent risk detection events from Entra ID Protection.
        Requires IdentityRiskEvent.Read.All and P2 licence.
    .PARAMETER Hours
        How far back to look. Default: 72.
    .PARAMETER RiskLevel
        Filter by risk level: low, medium, high.
    .EXAMPLE
        Get-EntraRiskDetections -Hours 24
        Get-EntraRiskDetections -RiskLevel high
    #>
    [CmdletBinding()]
    param(
        [int]$Hours = 72,
        [ValidateSet('low','medium','high','')]
        [string]$RiskLevel = ''
    )

    $since   = (Get-Date).ToUniversalTime().AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $filters = @("detectedDateTime ge $since")
    if ($RiskLevel) { $filters += "riskLevel eq '$RiskLevel'" }

    Get-MgRiskDetection -Filter ($filters -join ' and ') -All |
        Select-Object DetectedDateTime, UserDisplayName, UserPrincipalName,
            RiskLevel, RiskState, RiskDetail,
            @{N='DetectionType'; E={ $_.RiskEventType }},
            @{N='Location';      E={ "$($_.Location.City), $($_.Location.CountryOrRegion)" }},
            IpAddress, AdditionalInfo |
        Sort-Object DetectedDateTime -Descending
}

function Confirm-EntraUserCompromised {
    <#
    .SYNOPSIS
        Mark a risky user as confirmed compromised in Entra ID Protection.
        This triggers any CA policies scoped to confirmedCompromised users.
    .EXAMPLE
        Confirm-EntraUserCompromised -UserId "abc123"
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$UserId
    )

    if ($PSCmdlet.ShouldProcess($UserId, 'Confirm user compromised')) {
        Invoke-MgGraphRequest -Method POST `
            -Uri 'https://graph.microsoft.com/v1.0/identityProtection/riskyUsers/confirmCompromised' `
            -Body (@{ userIds = @($UserId) } | ConvertTo-Json)
        Write-Host "✓ User $UserId marked as confirmed compromised." -ForegroundColor Yellow
    }
}

function Invoke-EntraDismissUserRisk {
    <#
    .SYNOPSIS
        Dismiss the risk for a user in Entra ID Protection.
    .EXAMPLE
        Invoke-EntraDismissUserRisk -UserId "abc123"
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$UserId
    )

    if ($PSCmdlet.ShouldProcess($UserId, 'Dismiss user risk')) {
        Invoke-MgGraphRequest -Method POST `
            -Uri 'https://graph.microsoft.com/v1.0/identityProtection/riskyUsers/dismiss' `
            -Body (@{ userIds = @($UserId) } | ConvertTo-Json)
        Write-Host "✓ Risk dismissed for user $UserId." -ForegroundColor Green
    }
}

#endregion

#region ─── PIM (PRIVILEGED IDENTITY MANAGEMENT) ─────────────────────────────

function Get-EntraPIMEligibleAssignments {
    <#
    .SYNOPSIS
        Get all eligible (not yet activated) PIM role assignments.
        Requires PrivilegedAccess.Read.AzureAD and P2 licence.
    .PARAMETER RoleName
        Filter to a specific role display name.
    .EXAMPLE
        Get-EntraPIMEligibleAssignments
        Get-EntraPIMEligibleAssignments -RoleName "Global Administrator"
    #>
    [CmdletBinding()]
    param(
        [string]$RoleName
    )

    # Use beta endpoint — v1.0 PIM roleEligibilityScheduleInstances is GA but beta has richer data
    $uri  = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=roleDefinition,principal'
    $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -OutputType PSObject

    $assignments = $resp.value
    # Handle pagination
    while ($resp.'@odata.nextLink') {
        $resp        = Invoke-MgGraphRequest -Uri $resp.'@odata.nextLink' -Method GET -OutputType PSObject
        $assignments += $resp.value
    }

    $result = $assignments | ForEach-Object {
        [PSCustomObject]@{
            PrincipalName     = $_.principal.displayName
            PrincipalUPN      = $_.principal.userPrincipalName
            RoleName          = $_.roleDefinition.displayName
            AssignmentType    = 'Eligible'
            StartDateTime     = $_.startDateTime
            EndDateTime       = $_.endDateTime ?? 'Permanent'
            MemberType        = $_.memberType
        }
    }

    if ($RoleName) { $result = $result | Where-Object { $_.RoleName -eq $RoleName } }
    $result | Sort-Object RoleName, PrincipalName
}

function Get-EntraPIMActiveAssignments {
    <#
    .SYNOPSIS
        Get all currently active PIM role assignments (both permanent and activated).
        Requires PrivilegedAccess.Read.AzureAD and P2 licence.
    .PARAMETER RoleName
        Filter to a specific role display name.
    .PARAMETER ActivatedOnly
        Return only time-bound activated assignments (excludes permanent direct assignments).
    .EXAMPLE
        Get-EntraPIMActiveAssignments
        Get-EntraPIMActiveAssignments -ActivatedOnly
        Get-EntraPIMActiveAssignments -RoleName "Global Administrator"
    #>
    [CmdletBinding()]
    param(
        [string]$RoleName,
        [switch]$ActivatedOnly
    )

    $uri  = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=roleDefinition,principal'
    $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -OutputType PSObject

    $assignments = $resp.value
    while ($resp.'@odata.nextLink') {
        $resp        = Invoke-MgGraphRequest -Uri $resp.'@odata.nextLink' -Method GET -OutputType PSObject
        $assignments += $resp.value
    }

    $result = $assignments | ForEach-Object {
        [PSCustomObject]@{
            PrincipalName     = $_.principal.displayName
            PrincipalUPN      = $_.principal.userPrincipalName
            RoleName          = $_.roleDefinition.displayName
            AssignmentType    = 'Active'
            AssignmentReason  = $_.assignmentType   # Assigned = permanent, Activated = PIM activated
            StartDateTime     = $_.startDateTime
            EndDateTime       = $_.endDateTime ?? 'Permanent'
            MemberType        = $_.memberType
        }
    }

    if ($ActivatedOnly) { $result = $result | Where-Object { $_.AssignmentReason -eq 'Activated' } }
    if ($RoleName)      { $result = $result | Where-Object { $_.RoleName -eq $RoleName } }
    $result | Sort-Object RoleName, PrincipalName
}

function Get-EntraPIMSummary {
    <#
    .SYNOPSIS
        Combined view of eligible vs active PIM assignments per role.
        Useful for access reviews — shows who has standing vs just-in-time access.
    #>
    $eligible = Get-EntraPIMEligibleAssignments
    $active   = Get-EntraPIMActiveAssignments

    $allRoles = ($eligible + $active | Select-Object -ExpandProperty RoleName -Unique | Sort-Object)

    foreach ($role in $allRoles) {
        [PSCustomObject]@{
            RoleName          = $role
            EligibleCount     = ($eligible | Where-Object RoleName -eq $role | Measure-Object).Count
            ActiveCount       = ($active   | Where-Object RoleName -eq $role | Measure-Object).Count
            PermanentCount    = ($active   | Where-Object { $_.RoleName -eq $role -and $_.AssignmentReason -eq 'Assigned' } | Measure-Object).Count
            ActivatedCount    = ($active   | Where-Object { $_.RoleName -eq $role -and $_.AssignmentReason -eq 'Activated' } | Measure-Object).Count
        }
    }
}

#endregion

#region ─── OAUTH2 APP CONSENT & PERMISSIONS ──────────────────────────────────

function Get-EntraOAuth2PermissionGrants {
    <#
    .SYNOPSIS
        List all OAuth2 delegated permission grants (app consents) in the tenant.
        Shows which apps users have consented to and what delegated scopes were granted.
        Requires Application.Read.All.
    .PARAMETER AppDisplayName
        Filter to a specific app by partial display name.
    .PARAMETER HighRiskOnly
        Flag grants containing high-risk scopes (Mail.*, Files.*, Directory.*Write*).
    .EXAMPLE
        Get-EntraOAuth2PermissionGrants
        Get-EntraOAuth2PermissionGrants -HighRiskOnly
        Get-EntraOAuth2PermissionGrants -AppDisplayName "Slack"
    #>
    [CmdletBinding()]
    param(
        [string]$AppDisplayName,
        [switch]$HighRiskOnly
    )

    $highRiskPatterns = @('Mail\.','Files\.','Directory\.\w+Write','User\.ReadWrite','offline_access.*Mail','Calendars\.ReadWrite','Contacts\.ReadWrite','Notes\.ReadWrite')

    $grants = Get-MgOauth2PermissionGrant -All

    $results = foreach ($grant in $grants) {
        # Resolve the service principal (app)
        $sp = Get-MgServicePrincipal -ServicePrincipalId $grant.ClientId -Property 'displayName,appId' -ErrorAction SilentlyContinue

        # Resolve the principal (user) if delegated
        $principalName = if ($grant.PrincipalId) {
            (Get-MgUser -UserId $grant.PrincipalId -Property 'userPrincipalName' -ErrorAction SilentlyContinue).UserPrincipalName
        } else {
            'All Users (tenant-wide)'
        }

        $scopes    = $grant.Scope -split ' ' | Where-Object { $_ }
        $isHighRisk = $scopes | Where-Object { $scope = $_; $highRiskPatterns | Where-Object { $scope -match $_ } }

        [PSCustomObject]@{
            AppName        = $sp.DisplayName
            AppId          = $sp.AppId
            ConsentType    = $grant.ConsentType   # Principal = user, AllPrincipals = admin
            GrantedTo      = $principalName
            Scopes         = $scopes -join ', '
            ScopeCount     = $scopes.Count
            HighRiskScopes = ($isHighRisk -join ', ')
            IsHighRisk     = [bool]$isHighRisk
            ExpiryTime     = $grant.ExpiryTime
        }
    }

    if ($AppDisplayName) { $results = $results | Where-Object { $_.AppName -like "*$AppDisplayName*" } }
    if ($HighRiskOnly)   { $results = $results | Where-Object { $_.IsHighRisk } }

    $results | Sort-Object @{Expression='IsHighRisk'; Descending=$true}, AppName
}

function Get-EntraServicePrincipalAppRoleAssignments {
    <#
    .SYNOPSIS
        List all application (app-to-app) role assignments granted to service principals.
        These are admin-granted permissions with no user context — often the highest privilege.
        Requires Application.Read.All.
    .PARAMETER AppDisplayName
        Filter to a specific service principal by partial name.
    .PARAMETER HighRiskOnly
        Flag assignments with write, all, or directory-level permissions.
    .EXAMPLE
        Get-EntraServicePrincipalAppRoleAssignments
        Get-EntraServicePrincipalAppRoleAssignments -HighRiskOnly
    #>
    [CmdletBinding()]
    param(
        [string]$AppDisplayName,
        [switch]$HighRiskOnly
    )

    $highRiskTerms = @('Write','All','FullControl','ReadWrite','Directory','Member','Privileged')

    # Get all service principals (skip Microsoft first-party to reduce noise)
    $sps = Get-MgServicePrincipal -Filter "tags/any(t:t eq 'WindowsAzureActiveDirectoryIntegratedApp')" `
        -Property 'id,displayName,appId' -All -ErrorAction SilentlyContinue

    if (-not $sps) {
        # Fallback: get all non-Microsoft SPs
        $sps = Get-MgServicePrincipal -Property 'id,displayName,appId,appOwnerOrganizationId' -All |
            Where-Object { $_.AppOwnerOrganizationId -ne 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' }  # Exclude Microsoft
    }

    if ($AppDisplayName) { $sps = $sps | Where-Object { $_.DisplayName -like "*$AppDisplayName*" } }

    $results = foreach ($sp in $sps) {
        $assignments = Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All -ErrorAction SilentlyContinue
        foreach ($a in $assignments) {
            # Resolve the resource SP to get the permission name
            $resourceSP  = Get-MgServicePrincipal -ServicePrincipalId $a.ResourceId -Property 'displayName,appRoles' -ErrorAction SilentlyContinue
            $roleName    = ($resourceSP.AppRoles | Where-Object { $_.Id -eq $a.AppRoleId }).Value

            $isHighRisk  = $highRiskTerms | Where-Object { $roleName -like "*$_*" }

            [PSCustomObject]@{
                AppName      = $sp.DisplayName
                AppId        = $sp.AppId
                Resource     = $resourceSP.DisplayName
                Permission   = $roleName
                IsHighRisk   = [bool]$isHighRisk
                GrantedOn    = $a.CreatedDateTime
            }
        }
    }

    if ($HighRiskOnly) { $results = $results | Where-Object { $_.IsHighRisk } }
    $results | Sort-Object @{Expression='IsHighRisk'; Descending=$true}, AppName, Resource
}

#endregion



function Invoke-GraphRequest {
    <#
    .SYNOPSIS
        Wrapper around Invoke-MgGraphRequest for raw Graph API calls.
    .EXAMPLE
        Invoke-GraphRequest -Uri "https://graph.microsoft.com/v1.0/users?`$top=5"
        Invoke-GraphRequest -Uri "https://graph.microsoft.com/beta/users" -Method GET
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Uri,
        [ValidateSet('GET','POST','PATCH','PUT','DELETE')]
        [string]$Method = 'GET',
        [hashtable]$Body
    )

    $params = @{ Uri = $Uri; Method = $Method; OutputType = 'PSObject' }
    if ($Body) { $params['Body'] = ($Body | ConvertTo-Json -Depth 10) }

    Invoke-MgGraphRequest @params
}

function Export-EntraReport {
    <#
    .SYNOPSIS
        Export any collection of objects to CSV with a timestamped filename.
    .EXAMPLE
        Get-EntraPrivilegedUsers | Export-EntraReport -Name "PrivilegedUsers"
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [object[]]$InputObject,

        [Parameter(Mandatory)]
        [string]$Name,

        [string]$OutputPath = '.'
    )

    begin   { $data = @() }
    process { $data += $InputObject }
    end {
        $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $file      = Join-Path $OutputPath "${Name}_${timestamp}.csv"
        $data | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
        Write-Host "✓ Report saved: $file" -ForegroundColor Green
        $file
    }
}

#endregion

# ── Quick-start reminder ───────────────────────────────────────────────────────
Write-Host @"

  graph-helpers.ps1 loaded.

  Getting started:
    Connect-GraphEntra                          # Interactive (delegated)
    Connect-GraphEntra -TenantId X -ClientId Y -CertificateThumbprint Z  # App-only

  Users & Groups:
    Get-EntraUser, New-EntraUser, Set-EntraUserEnabled, Get-StaleEntraUsers
    Get-EntraGroup, Get-EntraGroupMembers, Add-EntraGroupMember

  Roles & Privileged Access:
    Get-EntraRoleMembers, Get-EntraUserRoles, Get-EntraPrivilegedUsers
    Get-EntraPIMEligibleAssignments, Get-EntraPIMActiveAssignments, Get-EntraPIMSummary

  Guest / B2B:
    Get-EntraGuestUsers, Get-StaleGuests, Remove-EntraGuestUser

  Identity Protection (requires P2):
    Get-EntraRiskyUsers, Get-EntraRiskDetections
    Confirm-EntraUserCompromised, Invoke-EntraDismissUserRisk

  App Consent & Permissions:
    Get-EntraOAuth2PermissionGrants [-HighRiskOnly]
    Get-EntraServicePrincipalAppRoleAssignments [-HighRiskOnly]

  Apps, Licences, MFA:
    Get-EntraServicePrincipal, Get-EntraAppRegistration
    Get-EntraTenantLicenses, Get-EntraUsersWithoutLicense
    Get-EntraUserAuthMethods, Get-EntraUsersWithoutMFA
    Get-EntraConditionalAccessPolicies

  Logs & Reporting:
    Get-EntraAuditLogs, Get-EntraSignInLogs
    Export-EntraReport

"@ -ForegroundColor Cyan
