[CmdletBinding()]
param(
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [string]$OutputPath = "$env:GITHUB_WORKSPACE/overlap-results.json",
    [switch]$Enabled
)

$ErrorActionPreference = 'Stop'
$results = [ordered]@{
    enabled = [bool]$Enabled
    analyzedAt = (Get-Date).ToUniversalTime().ToString('o')
    rules = @()
}

if (-not $Enabled) {
    $results.rules = @(@{ status = 'disabled'; reason = 'Overlap analysis disabled by admin policy' })
    $results | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding utf8
    Write-Output "Overlap analysis disabled"
    exit 0
}

$token = $env:DEFENDER_ACCESS_TOKEN
$inventoryEndpoint = $env:DEFENDER_RULE_INVENTORY_URL
$candidateRules = Get-ChildItem -Path $RuleRoot -Directory

foreach ($directory in $candidateRules) {
    $preferredKqlPath = Join-Path $directory.FullName 'rule.kql'
    $kqlFiles = @(
        if (Test-Path $preferredKqlPath) {
            Get-Item $preferredKqlPath
        } else {
            Get-ChildItem -Path $directory.FullName -Filter '*.kql' -File
        }
    )
    if ($kqlFiles.Count -ne 1) { throw "Rule '$($directory.Name)' must contain exactly one .kql file" }
    $kql = (Get-Content $kqlFiles[0].FullName -Raw).ToLowerInvariant()
    $normalized = (($kql -replace '[^a-z0-9_]',' ') -split '\s+' | Where-Object { $_ }) -join ' '
    $inventory = @()

    if ($token -and $inventoryEndpoint) {
        try {
            $headers = @{ Authorization = "Bearer $token"; Accept = 'application/json' }
            $inventory = @(Invoke-RestMethod -Method Get -Uri $inventoryEndpoint -Headers $headers -TimeoutSec 60)
            if ($inventory.Count -eq 1 -and $inventory[0].value) {
                $inventory = @($inventory[0].value)
            }
        } catch {
            throw "Unable to retrieve deployed rule inventory: $($_.Exception.Message)"
        }
    }

    $overlapMatches = foreach ($deployed in $inventory) {
        $deployedKql = [string]($deployed.query -as [string])
        if (-not $deployedKql) { $deployedKql = [string]($deployed.Query -as [string]) }
        if (-not $deployedKql -and $deployed.queryCondition) {
            $deployedKql = [string]$deployed.queryCondition.queryText
        }
        $deployedNormalized = (($deployedKql.ToLowerInvariant() -replace '[^a-z0-9_]',' ') -split '\s+' | Where-Object { $_ }) -join ' '
        if (-not $deployedNormalized) { continue }

        $candidateTerms = @($normalized -split ' ')
        $deployedTerms = @($deployedNormalized -split ' ')
        $intersection = @($candidateTerms | Where-Object { $deployedTerms -contains $_ }).Count
        $union = (@($candidateTerms) + @($deployedTerms) | Sort-Object -Unique).Count
        $score = if ($union -eq 0) { 0 } else { [math]::Round($intersection / [double]$union, 4) }

        [pscustomobject]@{
            ruleId = $deployed.id
            displayName = $deployed.displayName
            similarity = $score
            level = if ($score -ge 0.9) { 'exact' } elseif ($score -ge 0.7) { 'high' } elseif ($score -ge 0.4) { 'medium' } else { 'low' }
        }
    }

    $topMatches = @($overlapMatches | Sort-Object similarity -Descending | Select-Object -First 10)
    $results.rules += [pscustomobject]@{
        candidateId = $directory.Name
        inventoryAvailable = [bool]($inventory.Count)
        matches = $topMatches
    }
}

$results | ConvertTo-Json -Depth 10 | Set-Content -Path $OutputPath -Encoding utf8
Write-Output "Overlap results written to $OutputPath"
