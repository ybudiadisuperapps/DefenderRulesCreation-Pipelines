[CmdletBinding()]
param(
    [string] $RuleRoot = "$PSScriptRoot/../rules",
    [string] $OverlapPath = "$env:GITHUB_WORKSPACE/overlap-results.json",
    [string] $SimulationPath = "$env:GITHUB_WORKSPACE/simulation-results.json",
    [string] $OutputPath = "$env:GITHUB_WORKSPACE/ai-review.json"
)

$ErrorActionPreference = 'Stop'
$review = [ordered]@{
    enabled = $false
    reviewedAt = (Get-Date).ToUniversalTime().ToString('o')
    findings = @('AI metadata is drafted locally with Copilot. CI does not call an inference endpoint.',
        'Independent human review of the latest frozen snapshot is required.')
}
$review | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding utf8
