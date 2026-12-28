[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RuleId,
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'
$directory = Join-Path $RuleRoot $RuleId
if (-not (Test-Path $directory)) { throw "Rule '$RuleId' was not found" }

$metadataPath = Join-Path $directory 'metadata.json'
$preferredKqlPath = Join-Path $directory 'rule.kql'
$kqlFiles = @(
    if (Test-Path $preferredKqlPath) {
        Get-Item $preferredKqlPath
    } else {
        Get-ChildItem -Path $directory -Filter '*.kql' -File
    }
)
if ($kqlFiles.Count -ne 1) { throw "Rule '$RuleId' must contain exactly one .kql file" }
$kqlPath = $kqlFiles[0].FullName
$metadata = Get-Content $metadataPath -Raw | ConvertFrom-Json
if ($metadata.metadataApproved -ne $true) {
    throw "Rule '$RuleId' metadata has not been approved. Set metadataApproved to true after human review."
}
$query = (Get-Content $kqlPath -Raw).Trim()

$payload = [ordered]@{
    id = $metadata.id
    displayName = $metadata.displayName
    description = $metadata.description
    severity = $metadata.severity
    enabled = [bool]$metadata.enabled
    query = $query
    queryTimeRange = $metadata.queryTimeRange
    schedule = $metadata.schedule
    mitre = $metadata.mitre
    entities = $metadata.entities
}

if ($WhatIf) {
    Write-Output "DRY-RUN: $($payload | ConvertTo-Json -Depth 10 -Compress)"
    exit 0
}

$token = $env:DEFENDER_ACCESS_TOKEN
$deployEndpoint = $env:DEFENDER_DEPLOYMENT_URL
$deploymentEnabled = $env:DEFENDER_DEPLOYMENT_ENABLED -in @('true','1','yes')

if (-not $token -or -not $deployEndpoint) {
    throw "DEFENDER_ACCESS_TOKEN and DEFENDER_DEPLOYMENT_URL are required"
}
if (-not $deploymentEnabled) {
    throw "Live Defender deployment is disabled. Confirm the endpoint contract and set DEFENDER_DEPLOYMENT_ENABLED=true."
}

$headers = @{ Authorization = "Bearer $token"; Accept = 'application/json'; 'Content-Type' = 'application/json' }
$previousStatePath = if ($env:DEFENDER_RULE_STATE_PATH) { $env:DEFENDER_RULE_STATE_PATH } else { Join-Path $env:GITHUB_WORKSPACE "previous-$RuleId.json" }
$previous = $null
try {
    $previous = Invoke-RestMethod -Method Get -Uri "$deployEndpoint/$RuleId" -Headers $headers -TimeoutSec 60
    $previous | ConvertTo-Json -Depth 10 | Set-Content -Path $previousStatePath -Encoding utf8
} catch {
    Write-Output "No previous rule state was available for $RuleId"
}

$jsonBody = $payload | ConvertTo-Json -Depth 10 -Compress

if ($null -ne $previous) {
    try {
        $response = Invoke-RestMethod `
            -Method Patch `
            -Uri "$deployEndpoint/$RuleId" `
            -Headers $headers `
            -Body $jsonBody `
            -TimeoutSec 300
    } catch {
        $statusCode = $_.Exception.Response.StatusCode
        $details = $_.ErrorDetails.Message
        throw "Defender rule update failed for '$RuleId' using PATCH '$deployEndpoint/$RuleId'. Status: $statusCode. Response: $details"
    }
    Write-Output "Updated $RuleId"
} else {
    try {
        $response = Invoke-RestMethod `
            -Method Post `
            -Uri $deployEndpoint `
            -Headers $headers `
            -Body $jsonBody `
            -TimeoutSec 300
    } catch {
        $statusCode = $_.Exception.Response.StatusCode
        $details = $_.ErrorDetails.Message
        throw "Defender rule creation failed for '$RuleId' using POST '$deployEndpoint'. Status: $statusCode. Response: $details"
    }
    Write-Output "Created $RuleId"
}
$response | ConvertTo-Json -Depth 10 -Compress
