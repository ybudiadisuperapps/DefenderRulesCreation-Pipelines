[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$Repository,

    [string]$DisplayName = "Defender GitHub Actions",

    [string]$TenantId,

    [string]$ExistingApplicationId,

    [string]$DefenderResourceAppId,

    [string[]]$DefenderApplicationPermissionIds,

    [string[]]$DefenderDelegatedPermissionIds,

    [string[]]$AdditionalFederatedCredentialSubjects,

    [switch]$GrantAdminConsent
)

$ErrorActionPreference = "Stop"

function Assert-AzureCli {
    param([string]$Tenant)

    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        throw "Azure CLI 'az' is required."
    }

    $account = az account show 2>$null | ConvertFrom-Json
    if (-not $account) {
        throw "Run 'az login' before running this script."
    }

    if ($Tenant) {
        $subscriptionId = az account list --all --query "[?tenantId=='$Tenant'].id | [0]" -o tsv
        if ($LASTEXITCODE -ne 0 -or -not $subscriptionId) {
            throw "Azure CLI is not logged in to tenant '$Tenant'. Run 'az login --tenant $Tenant' and try again."
        }

        az account set --subscription $subscriptionId
        if ($LASTEXITCODE -ne 0) {
            throw "Unable to select a subscription for Azure CLI tenant '$Tenant'."
        }

        $activeTenant = az account show --query tenantId -o tsv
        if ($LASTEXITCODE -ne 0 -or $activeTenant -ne $Tenant) {
            throw "Unable to activate Azure CLI tenant '$Tenant'."
        }
    }
}

function Invoke-AzRestWithJsonBody {
    param(
        [Parameter(Mandatory)]
        [ValidateSet("POST", "PATCH")]
        [string]$Method,

        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [string]$JsonBody
    )

    $bodyPath = Join-Path ([System.IO.Path]::GetTempPath()) ("defender-workload-$([guid]::NewGuid()).json")
    [System.IO.File]::WriteAllText($bodyPath, $JsonBody, [System.Text.UTF8Encoding]::new($false))

    try {
        az rest `
            --method $Method `
            --uri $Uri `
            --headers "Content-Type=application/json" "Accept=application/json" `
            --body "@$bodyPath" *> $null
        return $LASTEXITCODE
    }
    finally {
        Remove-Item -LiteralPath $bodyPath -Force -ErrorAction SilentlyContinue
    }
}

function Get-Application {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ApplicationId, [string]$DisplayName)
    if ($ApplicationId) {
        $application = az ad app show --id $ApplicationId 2>$null | ConvertFrom-Json
        if (-not $application) {
            throw "Existing application '$ApplicationId' was not found."
        }
        return $application
    }

    $applicationMatches = @(az ad app list --display-name $DisplayName --all |
        ConvertFrom-Json |
        Where-Object { $_.displayName -eq $DisplayName })

    if ($applicationMatches.Count -gt 1) {
        throw "Multiple applications named '$DisplayName' were found. Pass -ExistingApplicationId."
    }

    if ($applicationMatches.Count -eq 1) {
        return $applicationMatches[0]
    }

    if (-not $PSCmdlet.ShouldProcess($DisplayName, "Create Microsoft Entra application")) {
        return [pscustomobject]@{ appId = "<dry-run-app-id>"; id = "<dry-run-object-id>"; displayName = $DisplayName }
    }

    $application = az ad app create --display-name $DisplayName --sign-in-audience AzureADMyOrg |
        ConvertFrom-Json
    if (-not $application) {
        throw "Microsoft Entra application creation failed."
    }
    return $application
}

function Get-ServicePrincipalOrCreate {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ApplicationId)

    if ($ApplicationId -match '^<.*>$') {
        return [pscustomobject]@{ id = "<dry-run-service-principal-id>" }
    }

    $servicePrincipal = az ad sp show --id $ApplicationId 2>$null | ConvertFrom-Json
    if ($servicePrincipal) {
        return $servicePrincipal
    }

    if (-not $PSCmdlet.ShouldProcess($ApplicationId, "Create application service principal")) {
        return [pscustomobject]@{ id = "<dry-run-service-principal-id>" }
    }

    $servicePrincipal = az ad sp create --id $ApplicationId | ConvertFrom-Json
    if (-not $servicePrincipal) {
        throw "Service principal creation failed for application '$ApplicationId'."
    }
    return $servicePrincipal
}

function Add-FederatedCredential {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$ApplicationObjectId,
        [string]$Name,
        [string]$Subject
    )

    if ($ApplicationObjectId -match '^<.*>$') {
        Write-Output "DRY-RUN: Add federated credential '$Name' for subject '$Subject'."
        return
    }

    $existing = az ad app federated-credential list --id $ApplicationObjectId |
        ConvertFrom-Json |
        Where-Object { $_.subject -eq $Subject }

    if ($existing) {
        Write-Output "Federated credential '$Name' already exists."
        return
    }

    if (-not $PSCmdlet.ShouldProcess($Name, "Add federated identity credential")) {
        Write-Output "DRY-RUN: Add federated credential '$Name' for subject '$Subject'."
        return
    }

    $credential = [ordered]@{
        name = $Name
        issuer = "https://token.actions.githubusercontent.com"
        subject = $Subject
        audiences = @("api://AzureADTokenExchange")
        description = "GitHub Actions workload identity for $Repository"
    } | ConvertTo-Json -Compress -Depth 5

    $restExitCode = Invoke-AzRestWithJsonBody `
        -Method "POST" `
        -Uri "https://graph.microsoft.com/v1.0/applications/$ApplicationObjectId/federatedIdentityCredentials" `
        -JsonBody $credential

    if ($restExitCode -ne 0) {
        throw "Unable to add federated identity credential '$Name'."
    }
    Write-Output "Federated credential '$Name' created."
}

function Add-DefenderRequiredResourceAccess {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$ApplicationObjectId,
        [string]$ResourceAppId,
        [string[]]$ApplicationPermissionIds,
        [string[]]$DelegatedPermissionIds
)

    if (-not $ResourceAppId) {
        return
    }

    $application = az rest `
        --method GET `
        --uri "https://graph.microsoft.com/v1.0/applications/$ApplicationObjectId" |
        ConvertFrom-Json

    $requiredResources = @($application.requiredResourceAccess)
    $resourceAccess = @(
        foreach ($permissionId in $ApplicationPermissionIds) {
            [pscustomobject]@{
                id = $permissionId
                type = "Role"
            }
        }
        foreach ($permissionId in $DelegatedPermissionIds) {
            [pscustomobject]@{
                id = $permissionId
                type = "Scope"
            }
        }
    )

    if ($resourceAccess.Count -eq 0) {
        throw "DefenderResourceAppId was supplied but no permission IDs were supplied."
    }

    $existingResource = $requiredResources |
        Where-Object { $_.resourceAppId -eq $ResourceAppId } |
        Select-Object -First 1

    if ($existingResource) {
        $merged = @($existingResource.resourceAccess) + $resourceAccess |
            Sort-Object id, type -Unique
        $existingResource.resourceAccess = $merged
    } else {
        $requiredResources += [pscustomobject]@{
            resourceAppId = $ResourceAppId
            resourceAccess = $resourceAccess
        }
    }

    $body = [ordered]@{
        requiredResourceAccess = $requiredResources
    } | ConvertTo-Json -Depth 12 -Compress

    if (-not $PSCmdlet.ShouldProcess($DefenderResourceAppId, "Update Defender required resource access")) {
        Write-Output "DRY-RUN: Update requiredResourceAccess for Defender resource $DefenderResourceAppId."
        return
    }

    $restExitCode = Invoke-AzRestWithJsonBody `
        -Method "PATCH" `
        -Uri "https://graph.microsoft.com/v1.0/applications/$ApplicationObjectId" `
        -JsonBody $body

    if ($restExitCode -ne 0) {
        throw "Unable to update Defender required resource access."
    }
    Write-Output "Required resource access updated."
}

if ($Repository -notmatch '^[^/\s]+/[^/\s]+$') {
    throw "Repository must use '<owner>/<name>' format."
}

Assert-AzureCli -Tenant $TenantId

$application = Get-Application -ApplicationId $ExistingApplicationId -DisplayName $DisplayName
$applicationId = [string]$application.appId
$applicationObjectId = [string]$application.id

if (-not $applicationId -or -not $applicationObjectId) {
    throw "Application id and object id could not be resolved."
}

$servicePrincipal = Get-ServicePrincipalOrCreate -ApplicationId $applicationId

Add-FederatedCredential `
    -ApplicationObjectId $applicationObjectId `
    -Name "github-pull-request" `
    -Subject "repo:${Repository}:pull_request"

Add-FederatedCredential `
    -ApplicationObjectId $applicationObjectId `
    -Name "github-production-defender" `
    -Subject "repo:${Repository}:environment:production-defender"

Add-FederatedCredential `
    -ApplicationObjectId $applicationObjectId `
    -Name "github-main" `
    -Subject "repo:${Repository}:ref:refs/heads/main"

for ($subjectIndex = 0; $subjectIndex -lt $AdditionalFederatedCredentialSubjects.Count; $subjectIndex++) {
    $subject = $AdditionalFederatedCredentialSubjects[$subjectIndex]
    $subjectBytes = [System.Text.Encoding]::UTF8.GetBytes($subject)
    $subjectHash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($subjectBytes)
    $shortHash = -join ($subjectHash[0..5] | ForEach-Object { '{0:x2}' -f $_ })

    Add-FederatedCredential `
        -ApplicationObjectId $applicationObjectId `
        -Name "github-custom-$shortHash" `
        -Subject $subject
}

Add-DefenderRequiredResourceAccess `
    -ApplicationObjectId $applicationObjectId `
    -ResourceAppId $DefenderResourceAppId `
    -ApplicationPermissionIds $DefenderApplicationPermissionIds `
    -DelegatedPermissionIds $DefenderDelegatedPermissionIds

Add-DefenderRequiredResourceAccess `
    -ApplicationObjectId $applicationObjectId `
    -ResourceAppId "00000003-0000-0000-c000-000000000000" `
    -ApplicationPermissionIds @("e0fd9c8d-a12e-4cc9-9827-20c8c3cd6fb8") `
    -DelegatedPermissionIds @()

if ($GrantAdminConsent) {
    if (-not $PSCmdlet.ShouldProcess($applicationId, "Grant tenant-wide admin consent")) {
        Write-Output "DRY-RUN: Grant tenant-wide admin consent for application '$applicationId'."
    } else {
        az ad app permission admin-consent --id $applicationId
        if ($LASTEXITCODE -ne 0) {
            throw "Tenant-wide admin consent failed."
        }
        Write-Output "Tenant-wide admin consent granted."
    }
}

$tenant = az account show --query tenantId -o tsv
$subscription = az account show --query id -o tsv

$summary = [ordered]@{
    tenantId = $tenant
    subscriptionId = $subscription
    applicationId = $applicationId
    applicationObjectId = $applicationObjectId
    servicePrincipalObjectId = [string]$servicePrincipal.id
    repository = $Repository
    federatedSubjects = @(
        "repo:${Repository}:pull_request",
        "repo:${Repository}:environment:production-defender",
        "repo:${Repository}:ref:refs/heads/main"
    ) + @($AdditionalFederatedCredentialSubjects | Where-Object { $_ })
    adminConsentRequested = [bool]$GrantAdminConsent
}

$outputPath = Join-Path $PWD "defender-workload-identity.json"
if ($PSCmdlet.ShouldProcess($outputPath, "Write workload identity summary")) {
    $summary | ConvertTo-Json -Depth 8 | Set-Content -Path $outputPath -Encoding utf8
    Write-Output "Workload identity summary written to $outputPath"
} else {
    Write-Output "DRY-RUN: Workload identity summary would be written to $outputPath"
}
$summary | ConvertTo-Json -Depth 8
