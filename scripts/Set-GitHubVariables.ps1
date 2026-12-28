[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Repository = "ybudiadisuperapps/DefenderRulesCreation-Pipelines",

    [string]$AzureClientId = "8ae42ce9-cbac-4b5a-acd1-c979f5d441ae",

    [string]$AzureTenantId = "78c0a238-0d2e-4721-a2c2-e46ef9b2568d",

    [string]$DefenderAdvancedHuntingUrl = "https://api.security.microsoft.com/api/advancedhunting/run",

    [ValidatePattern('^https://[A-Za-z0-9.-]+')]
    [string]$DefenderRuleInventoryUrl = "https://graph.microsoft.com/v1.0/security/rules/detectionRules",

    [ValidatePattern('^https://[A-Za-z0-9.-]+')]
    [string]$DefenderDeploymentUrl = "https://graph.microsoft.com/v1.0/security/rules/detectionRules",

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9]+$')]
    [string]$DefenderAppId,

    [ValidatePattern('^https://[A-Za-z0-9.-]+')]
    [string]$AiReviewUrl,

    [bool]$OverlapAnalysisEnabled = $false,

    [bool]$SimulationEnabled = $false
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "GitHub CLI 'gh' is required."
}

gh auth status *> $null
if ($LASTEXITCODE -ne 0) {
    throw "GitHub CLI is not authenticated. Run 'gh auth login' and try again."
}

$variables = [ordered]@{
    AZURE_CLIENT_ID = $AzureClientId
    AZURE_TENANT_ID = $AzureTenantId
    DEFENDER_ADVANCED_HUNTING_URL = $DefenderAdvancedHuntingUrl
    DEFENDER_RULE_INVENTORY_URL = $DefenderRuleInventoryUrl
    DEFENDER_DEPLOYMENT_URL = $DefenderDeploymentUrl
    DEFENDER_APP_ID = $DefenderAppId
    DEFENDER_DEPLOYMENT_ENABLED = 'false'
    OVERLAP_ANALYSIS_ENABLED = $OverlapAnalysisEnabled.ToString().ToLowerInvariant()
    SIMULATION_ENABLED = $SimulationEnabled.ToString().ToLowerInvariant()
}

if ($AiReviewUrl) {
    $variables["AI_REVIEW_URL"] = $AiReviewUrl
}

foreach ($name in $variables.Keys) {
    $value = [string]$variables[$name]

    if (-not $PSCmdlet.ShouldProcess("$Repository variable $name", "Set to '$value'")) {
        continue
    }

    & gh variable set $name --repo $Repository --body $value
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to set GitHub variable '$name'."
    }

    Write-Output "Set $name"
}
