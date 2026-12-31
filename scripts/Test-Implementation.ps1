[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Resolve-Path "$PSScriptRoot/..").Path
)

$ErrorActionPreference = 'Stop'
Push-Location $RepositoryRoot
$approvalTestRoot = $null
try {
    $approvalTestRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("defender-rule-validation-" + [guid]::NewGuid())
    Copy-Item -Path ./rules -Destination $approvalTestRoot -Recurse
    & pwsh -NoProfile -File ./scripts/Validate-DefenderRule.ps1 -RuleRoot $approvalTestRoot
    if ($LASTEXITCODE -ne 0) { throw 'Rule validation failed.' }

    & ./scripts/Compare-DefenderRules.ps1 -Enabled:$false -OutputPath (Join-Path $env:TEMP 'overlap-results.json')
    & ./scripts/Invoke-AiMetadataReview.ps1 -OutputPath (Join-Path $env:TEMP 'ai-review.json')

    foreach ($scriptPath in @(
        './scripts/Validate-DefenderRule.ps1',
        './scripts/Compare-DefenderRules.ps1',
        './scripts/Invoke-DefenderRuleSimulation.ps1',
        './scripts/Deploy-DefenderRule.ps1',
        './scripts/Invoke-AiMetadataReview.ps1',
        './scripts/Set-GitHubRuleset.ps1',
        './scripts/New-DefenderGitHubWorkloadIdentity.ps1',
        './scripts/Set-GitHubVariables.ps1',
        './scripts/New-DefenderRuleMetadata.ps1',
        './scripts/DefenderMetadata.ps1',
        './scripts/New-DefenderRulePullRequest.ps1',
        './scripts/Invoke-DefenderMetadataSnapshot.ps1',
        './scripts/Test-DefenderMetadataSnapshot.ps1',
        './scripts/Test-DefenderDeploymentApproval.ps1',
        './scripts/Test-DefenderAdvancedHunting.ps1'
    )) {
        $tokens = $null
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $scriptPath), [ref]$tokens, [ref]$errors)
        if ($errors.Count -gt 0) {
            throw "$scriptPath has syntax errors: $($errors | Out-String)"
        }
    }

    Write-Output 'Implementation smoke test passed'
} finally {
    Pop-Location
    if ($approvalTestRoot -and (Test-Path $approvalTestRoot)) {
        Remove-Item -Path $approvalTestRoot -Recurse -Force
    }
}
