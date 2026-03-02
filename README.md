# PS-Graph_Helpers

A collection of PowerShell helper functions for **Microsoft Entra ID administration** via the Microsoft Graph API. Covers the most common day-to-day operations an admin or engineer needs — authentication, users, groups, app registrations, conditional access, roles, licenses, MFA, audit logs, guest management, identity protection, PIM, and OAuth2 consent.

## Requirements

| Requirement | Version |
|---|---|
| PowerShell | 5.1 or 7+ |
| Microsoft.Graph SDK | Latest |

Install the Graph SDK:

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
```

## Getting Started

Dot-source the helpers file:

```powershell
. .\Graph_helpers.ps1
```

Connect to Graph:

```powershell
# Interactive (delegated) — prompts for sign-in
Connect-GraphEntra

# App-only (certificate)
Connect-GraphEntra -TenantId "contoso.onmicrosoft.com" `
                   -ClientId  "<app-id>"              `
                   -CertificateThumbprint "<thumbprint>"
```

## Function Reference

### Authentication

| Function | Description |
|---|---|
| `Connect-GraphEntra` | Connect with sensible default delegated or app-only scopes |
| `Get-GraphContext` | Show current tenant, account, and auth type |

### Users

| Function | Description |
|---|---|
| `Get-EntraUser` | Look up one or more users by UPN, display name, or wildcard |
| `Get-EntraUserSignInActivity` | Last interactive & non-interactive sign-in timestamps |
| `Get-StaleEntraUsers` | Users who haven't signed in for N days |
| `New-EntraUser` | Create a new user with a random or supplied password |
| `Set-EntraUserEnabled` | Enable or disable a user account |

### Groups

| Function | Description |
|---|---|
| `Get-EntraGroup` | Search groups by display name |
| `Get-EntraGroupMembers` | List all members of a group |
| `Add-EntraGroupMember` | Add a user to a group |
| `Remove-EntraGroupMember` | Remove a user from a group |

### Service Principals & App Registrations

| Function | Description |
|---|---|
| `Get-EntraServicePrincipal` | Find service principals by display name |
| `Get-EntraAppRegistration` | Find app registrations and show their API permissions |

### Roles

| Function | Description |
|---|---|
| `Get-EntraRoleMembers` | List members of a built-in or custom directory role |
| `Get-EntraUserRoles` | All directory roles assigned to a specific user |
| `Get-EntraPrivilegedUsers` | Users assigned to any privileged role |

### Licenses

| Function | Description |
|---|---|
| `Get-EntraTenantLicenses` | All SKUs in the tenant with usage and remaining counts |
| `Get-EntraUsersWithoutLicense` | Enabled users who have no license assigned |

### MFA / Auth Methods

| Function | Description |
|---|---|
| `Get-EntraUserAuthMethods` | All registered authentication methods for a user |
| `Get-EntraUsersWithoutMFA` | Users with no strong auth method registered |

### Conditional Access

| Function | Description |
|---|---|
| `Get-EntraConditionalAccessPolicies` | List all CA policies with state and conditions summary |

### Audit Logs

| Function | Description |
|---|---|
| `Get-EntraAuditLogs` | Directory audit log events filtered by category / actor / date |
| `Get-EntraSignInLogs` | Sign-in logs filtered by user / app / risk / date |

### Guest / B2B

| Function | Description |
|---|---|
| `Get-EntraGuestUsers` | List all external guest accounts |
| `Get-StaleGuests` | Guests who haven't signed in for N days |
| `Remove-EntraGuestUser` | Delete a guest (with -WhatIf / -Confirm support) |

### Identity Protection

| Function | Description |
|---|---|
| `Get-EntraRiskyUsers` | Users flagged at a given risk level (low/medium/high) |
| `Get-EntraRiskDetections` | Risk detection events filtered by type / user / date |
| `Confirm-EntraUserCompromised` | Mark a user as compromised in Identity Protection |
| `Invoke-EntraDismissUserRisk` | Dismiss the risk state for a user |

### PIM (Privileged Identity Management)

| Function | Description |
|---|---|
| `Get-EntraPIMEligibleAssignments` | Eligible PIM role assignments (all or scoped by role/user) |
| `Get-EntraPIMActiveAssignments` | Active PIM role assignments |
| `Get-EntraPIMSummary` | Combined eligible + active PIM assignment count per role |

### OAuth2 App Consent & Permissions

| Function | Description |
|---|---|
| `Get-EntraOAuth2PermissionGrants` | Delegated permission grants, optionally filtered by SP or scope |
| `Get-EntraServicePrincipalAppRoleAssignments` | Application (app-role) permission assignments |

### Utilities

| Function | Description |
|---|---|
| `Invoke-GraphRequest` | Thin wrapper around `Invoke-MgGraphRequest` with auto-pagination |
| `Export-EntraReport` | Export any PSObject collection to CSV or JSON |

## Required Graph Scopes

Adjust to least-privilege for your scenario — these cover all functions in read mode:

```
User.Read.All
Group.Read.All
Directory.Read.All
Application.Read.All
Policy.Read.All
AuditLog.Read.All
RoleManagement.Read.Directory
RoleManagement.Read.All
UserAuthenticationMethod.Read.All
IdentityRiskyUser.Read.All
IdentityRiskEvent.Read.All
PrivilegedAccess.Read.AzureAD
```

Write operations additionally require the corresponding `*.ReadWrite.*` scopes and `User.ReadWrite.All`, `Group.ReadWrite.All`, `Directory.ReadWrite.All`.

## Examples

```powershell
# Find stale users inactive for 90+ days
Get-StaleEntraUsers -DaysInactive 90

# List all users with no MFA registered
Get-EntraUsersWithoutMFA

# Export risky users to CSV
Get-EntraRiskyUsers -RiskLevel high | Export-EntraReport -Path "risky_users.csv"

# Get PIM summary
Get-EntraPIMSummary

# Review all OAuth2 delegated grants for a specific app
Get-EntraOAuth2PermissionGrants -ServicePrincipalId "<sp-object-id>"

# Get sign-in logs for a user in the last 7 days
Get-EntraSignInLogs -UserId "jane@contoso.com" -DaysBack 7
```

## License

MIT — see [LICENSE](LICENSE).
