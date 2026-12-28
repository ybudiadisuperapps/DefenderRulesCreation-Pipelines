[CmdletBinding()]
param(
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [string]$OutputPath = "$env:GITHUB_WORKSPACE/simulation-results.json",
    [switch]$Enabled,
    [ValidateRange(1, 20)]
    [int]$Iterations = 5
)

$ErrorActionPreference = 'Stop'
$iterationsToRun = [Math]::Min($Iterations, 5)
$findings = [ordered]@{
    enabled = [bool]$Enabled
    iterationsRequested = $Iterations
    iterationsRun = 0
    liveData = $true
    serviceUnavailable = $false
    startedAt = (Get-Date).ToUniversalTime().ToString('o')
    rules = @()
}

if (-not $Enabled) {
    $findings.rules = @(@{ status = 'disabled'; reason = 'Simulation disabled by admin policy' })
    $findings | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding utf8
    Write-Output "Simulation disabled"
    exit 0
}

$token = $env:DEFENDER_ACCESS_TOKEN
$advancedHuntingUrl = if ($env:DEFENDER_ADVANCED_HUNTING_URL) { $env:DEFENDER_ADVANCED_HUNTING_URL } else { 'https://api.security.microsoft.com/api/advancedhunting/run' }
if (-not $token) {
    throw "DEFENDER_ACCESS_TOKEN is required for live/production simulation"
}

foreach ($directory in Get-ChildItem -Path $RuleRoot -Directory) {
    $metadata = Get-Content (Join-Path $directory.FullName 'metadata.json') -Raw | ConvertFrom-Json
    $preferredKqlPath = Join-Path $directory.FullName 'rule.kql'
    $kqlFiles = @(
        if (Test-Path $preferredKqlPath) {
            Get-Item $preferredKqlPath
        } else {
            Get-ChildItem -Path $directory.FullName -Filter '*.kql' -File
        }
    )
    if ($kqlFiles.Count -ne 1) { throw "Rule '$($directory.Name)' must contain exactly one .kql file" }
    $baseQuery = (Get-Content $kqlFiles[0].FullName -Raw).Trim()
    $iterationResults = @()
    $hours = 1
    if ($metadata.schedule -match '^PT([0-9]+)H$') { $hours = [int]$Matches[1] }
    if ($metadata.schedule -match '^PT([0-9]+)M$') { $hours = [math]::Max(1, [math]::Ceiling([int]$Matches[1] / 60)) }

    for ($i = 1; $i -le $iterationsToRun; $i++) {
        $headers = @{ Authorization = "Bearer $token"; Accept = 'application/json'; 'Content-Type' = 'application/json' }
        $end = (Get-Date).ToUniversalTime().AddHours(-($i - 1) * $hours)
        $start = $end.AddHours(-$hours)
        $windowQuery = "$baseQuery`n| where Timestamp between (datetime('$($start.ToString('o'))') .. datetime('$($end.ToString('o'))'))"
        $body = @{ Query = $windowQuery } | ConvertTo-Json -Compress
        $response = $null
        $unavailable = $false
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            try {
                $response = Invoke-RestMethod -Method Post -Uri $advancedHuntingUrl -Headers $headers -Body $body -TimeoutSec 300
                break
            } catch {
                $statusCode = if ($_.Exception.Response) { [string]$_.Exception.Response.StatusCode } else { "" }
                $details = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
                if ($attempt -lt 3 -and $statusCode -match '500|502|503|504|InternalServerError|BadGateway|ServiceUnavailable|GatewayTimeout') {
                    Start-Sleep -Seconds ([Math]::Pow(2, $attempt))
                    continue
                }
                if ($statusCode -match '500|502|503|504|InternalServerError|BadGateway|ServiceUnavailable|GatewayTimeout') {
                    $findings.serviceUnavailable = $true
                    $unavailable = $true
                    break
                }
                throw "Live simulation iteration $i failed for $($directory.Name). Status: $statusCode. Response: $details"
            }
        }

        if ($unavailable) {
            $iterationResults += [pscustomobject]@{
                iteration = $i
                matchCount = $null
                status = 'serviceUnavailable'
            }
        } else {
            $rowCount = if ($response.Results) { @($response.Results).Count } elseif ($response.PSObject.Properties.Name -contains 'Results') { 0 } else { 0 }
            $iterationResults += [pscustomobject]@{
                iteration = $i
                matchCount = $rowCount
                status = 'completed'
            }
        }
    }

    $findings.rules += [pscustomobject]@{
        ruleId = $directory.Name
        displayName = $metadata.displayName
        iterations = $iterationResults
    }
    $findings.iterationsRun = $iterationsToRun
}

$findings.completedAt = (Get-Date).ToUniversalTime().ToString('o')
$findings | ConvertTo-Json -Depth 10 | Set-Content -Path $OutputPath -Encoding utf8
Write-Output "Simulation results written to $OutputPath"
