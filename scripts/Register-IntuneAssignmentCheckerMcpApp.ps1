#Requires -Version 7.0
#Requires -Modules Microsoft.Graph.Authentication

<#
.SYNOPSIS
Creates or updates the one publisher-owned Entra app registration for the local MCP.

.DESCRIPTION
The script is intentionally idempotent and manages exactly one multi-tenant public
client named "Intune Assignment Checker MCP". It creates no secret, certificate,
development registration, service-principal credential, or Graph application role.

It configures delegated Microsoft Graph scopes only. It does not grant tenant-wide
admin consent; customer administrators retain control of consent in their tenants.

Use -WhatIf to inspect the intended write before changing the publisher tenant.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string]$TenantId
)

$ErrorActionPreference = 'Stop'
$appDisplayName = 'Intune Assignment Checker MCP'
$graphResourceAppId = '00000003-0000-0000-c000-000000000000'
$loopbackRedirectUri = 'http://localhost'

$coreScopes = @(
    'DeviceManagementConfiguration.Read.All'
    'DeviceManagementApps.Read.All'
    'GroupMember.Read.All'
)

$requestedScopes = @($coreScopes)

$sessionScopes = if ($WhatIfPreference) {
    @('Application.Read.All')
}
else {
    @('Application.ReadWrite.All')
}
$context = Get-MgContext
$grantedSessionScopes = @($context.Scopes)
$missingSessionScopes = @($sessionScopes | Where-Object { $grantedSessionScopes -notcontains $_ })
if (
    -not $context -or
    $context.TenantId -ne $TenantId -or
    $missingSessionScopes.Count -gt 0
) {
    Connect-MgGraph -TenantId $TenantId -Scopes $sessionScopes -NoWelcome
    $context = Get-MgContext
}
if ($context.TenantId -ne $TenantId) {
    throw "The active Microsoft Graph tenant '$($context.TenantId)' does not match the required publisher tenant '$TenantId'."
}

function Invoke-IacRegistrationGraphRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST', 'PATCH')]
        [string]$Method,

        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter()]
        [AllowNull()]
        [hashtable]$Body
    )

    if (-not $Path.StartsWith('/')) {
        throw 'Registration Graph paths must begin with a slash.'
    }

    $uri = "https://graph.microsoft.com/beta$Path"
    $parameters = @{
        Method      = $Method
        Uri         = $uri
        OutputType  = 'PSObject'
        ErrorAction = 'Stop'
    }
    if ($null -ne $Body) {
        $parameters.Body = ($Body | ConvertTo-Json -Depth 20 -Compress)
        $parameters.ContentType = 'application/json'
    }
    Invoke-MgGraphRequest @parameters
}

$graphServicePrincipals = Invoke-IacRegistrationGraphRequest -Method GET -Path (
    "/servicePrincipals?`$filter=appId%20eq%20'$graphResourceAppId'&`$select=id,appId"
)
$graphServicePrincipal = @($graphServicePrincipals.value)
if ($graphServicePrincipal.Count -ne 1) {
    throw "Expected one Microsoft Graph service principal, found $($graphServicePrincipal.Count)."
}

$permissionScopesResponse = Invoke-IacRegistrationGraphRequest -Method GET -Path (
    "/servicePrincipals/$($graphServicePrincipal[0].id)/publishedPermissionScopes"
)
$publishedPermissionScopes = @($permissionScopesResponse.value)

$scopeAccess = foreach ($scopeName in $requestedScopes) {
    $scope = @($publishedPermissionScopes | Where-Object {
        $_.value -eq $scopeName -and $_.isEnabled
    })
    if ($scope.Count -ne 1) {
        throw "Could not resolve enabled delegated Microsoft Graph scope '$scopeName'."
    }
    [ordered]@{ id = $scope[0].id; type = 'Scope' }
}

$escapedDisplayName = $appDisplayName.Replace("'", "''")
$existingResponse = Invoke-IacRegistrationGraphRequest -Method GET -Path (
    "/applications?`$filter=displayName%20eq%20'$([uri]::EscapeDataString($escapedDisplayName))'&`$select=id,appId,displayName,signInAudience,isFallbackPublicClient,publicClient,requiredResourceAccess"
)
$existingApps = @($existingResponse.value)
if ($existingApps.Count -gt 1) {
    throw "More than one app registration is named '$appDisplayName'. Refusing to choose or create another."
}

$desiredGraphAccess = [ordered]@{
    resourceAppId  = $graphResourceAppId
    resourceAccess = @($scopeAccess)
}

if ($existingApps.Count -eq 0) {
    $createBody = [ordered]@{
        displayName            = $appDisplayName
        signInAudience         = 'AzureADMultipleOrgs'
        isFallbackPublicClient = $true
        publicClient           = @{ redirectUris = @($loopbackRedirectUri) }
        requiredResourceAccess = @($desiredGraphAccess)
    }

    $registrationTarget = "'$appDisplayName' in publisher tenant '$TenantId'"
    if ($PSCmdlet.ShouldProcess($registrationTarget, 'Create the single multi-tenant public-client app registration')) {
        $app = Invoke-IacRegistrationGraphRequest -Method POST -Path '/applications' -Body $createBody
        Write-Host "Created '$appDisplayName'." -ForegroundColor Green
        Write-Output ([pscustomobject]@{
            DisplayName = $app.displayName
            ClientId    = $app.appId
            ObjectId    = $app.id
            TenantId    = $TenantId
            Scopes      = $requestedScopes
            Created     = $true
            AdminConsentUrlTemplate = "https://login.microsoftonline.com/{customer-tenant-id}/v2.0/adminconsent?client_id=$($app.appId)&redirect_uri=$([uri]::EscapeDataString($loopbackRedirectUri))&scope=$([uri]::EscapeDataString('https://graph.microsoft.com/.default'))"
        })
    }
    else {
        Write-Host "WhatIf: '$appDisplayName' would be created with client ID assigned by Entra." -ForegroundColor Yellow
    }
    return
}

$app = $existingApps[0]
$redirectUris = @($app.publicClient.redirectUris | Where-Object { $_ })
if ($redirectUris -notcontains $loopbackRedirectUri) {
    $redirectUris += $loopbackRedirectUri
}

$unexpectedResourceAccess = @($app.requiredResourceAccess | Where-Object {
    $_.resourceAppId -ne $graphResourceAppId
})
if ($unexpectedResourceAccess.Count -gt 0) {
    throw "The existing '$appDisplayName' registration contains permissions for another API. Remove them before using this purpose-built setup script."
}
$existingGraphAccess = @($app.requiredResourceAccess | Where-Object {
    $_.resourceAppId -eq $graphResourceAppId
})
$existingGraphRoles = @($existingGraphAccess.resourceAccess | Where-Object { $_.type -eq 'Role' })
if ($existingGraphRoles.Count -gt 0) {
    throw "The existing '$appDisplayName' registration contains Microsoft Graph application permissions. Remove them before using this delegated-only setup script."
}
$unexpectedGraphScopes = @($existingGraphAccess.resourceAccess | Where-Object {
    $_.type -eq 'Scope' -and $scopeAccess.id -notcontains $_.id
})
if ($unexpectedGraphScopes.Count -gt 0) {
    $unexpectedScopeNames = @($unexpectedGraphScopes | ForEach-Object {
        $scopeId = $_.id
        $knownScope = @($publishedPermissionScopes | Where-Object { $_.id -eq $scopeId })
        if ($knownScope.Count -eq 1) { $knownScope[0].value } else { $scopeId }
    })
    throw "The existing '$appDisplayName' registration contains unexpected delegated scopes: $($unexpectedScopeNames -join ', '). Remove them explicitly before using this exact-scope setup script."
}

$updateBody = [ordered]@{
    signInAudience         = 'AzureADMultipleOrgs'
    isFallbackPublicClient = $true
    publicClient           = @{ redirectUris = @($redirectUris) }
    requiredResourceAccess = @($desiredGraphAccess)
}

$registrationTarget = "'$appDisplayName' in publisher tenant '$TenantId'"
if ($PSCmdlet.ShouldProcess($registrationTarget, 'Update the existing app registration with the exact current read-only scope set')) {
    Invoke-IacRegistrationGraphRequest -Method PATCH -Path "/applications/$($app.id)" -Body $updateBody | Out-Null
    Write-Host "Updated the existing '$appDisplayName' registration." -ForegroundColor Green
}

Write-Output ([pscustomobject]@{
    DisplayName = $app.displayName
    ClientId    = $app.appId
    ObjectId    = $app.id
    TenantId    = $TenantId
    Scopes      = $requestedScopes
    Created     = $false
    AdminConsentUrlTemplate = "https://login.microsoftonline.com/{customer-tenant-id}/v2.0/adminconsent?client_id=$($app.appId)&redirect_uri=$([uri]::EscapeDataString($loopbackRedirectUri))&scope=$([uri]::EscapeDataString('https://graph.microsoft.com/.default'))"
})
