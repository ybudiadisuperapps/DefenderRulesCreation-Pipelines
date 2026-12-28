[CmdletBinding()]
param(
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [string]$OverlapPath = "$env:GITHUB_WORKSPACE/overlap-results.json",
    [string]$SimulationPath = "$env:GITHUB_WORKSPACE/simulation-results.json",
    [string]$OutputPath = "$env:GITHUB_WORKSPACE/ai-review.json"
)

$ErrorActionPreference = 'Stop'
$review = [ordered]@{
    enabled = [bool]$env:AI_REVIEW_URL
    reviewedAt = (Get-Date).ToUniversalTime().ToString('o')
    findings = @()
}

& "$PSScriptRoot/New-DefenderRuleMetadata.ps1" -RuleRoot $RuleRoot -Write

if (-not $env:AI_REVIEW_URL) {
    $review.findings = @('AI review disabled: AI_REVIEW_URL is not configured')
    $review | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding utf8
    exit 0
}

$rules = @()
foreach ($directory in Get-ChildItem -Path $RuleRoot -Directory) {
    $preferredKqlPath = Join-Path $directory.FullName 'rule.kql'
    $kqlFiles = @(
        if (Test-Path $preferredKqlPath) {
            Get-Item $preferredKqlPath
        } else {
            Get-ChildItem -Path $directory.FullName -Filter '*.kql' -File
        }
    )
    if ($kqlFiles.Count -ne 1) { throw "Rule '$($directory.Name)' must contain exactly one .kql file" }
    $rules += [pscustomobject]@{
        metadata = (Get-Content (Join-Path $directory.FullName 'metadata.json') -Raw | ConvertFrom-Json)
        kql = (Get-Content $kqlFiles[0].FullName -Raw).Trim()
    }
}

$overlap = if (Test-Path $OverlapPath) { Get-Content $OverlapPath -Raw } else { '{}' }
$simulation = if (Test-Path $SimulationPath) { Get-Content $SimulationPath -Raw } else { '{}' }
$body = @{
    task = 'Review Defender custom detection metadata and findings. Draft no deployment action. Return JSON findings and require human approval.'
    rules = $rules
    overlap = ($overlap | ConvertFrom-Json)
    simulation = ($simulation | ConvertFrom-Json)
} | ConvertTo-Json -Depth 12 -Compress

$headers = @{ 'Content-Type' = 'application/json'; Accept = 'application/json' }
if ($env:AI_REVIEW_TOKEN) { $headers.Authorization = "Bearer $env:AI_REVIEW_TOKEN" }

$response = Invoke-RestMethod -Method Post -Uri $env:AI_REVIEW_URL -Headers $headers -Body $body -TimeoutSec 300
$review.review = $response
$review | ConvertTo-Json -Depth 12 | Set-Content -Path $OutputPath -Encoding utf8
