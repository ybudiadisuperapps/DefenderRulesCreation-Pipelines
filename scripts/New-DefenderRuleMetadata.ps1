[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [switch]$Write
)

$ErrorActionPreference = 'Stop'
$generatedCount = 0

function Get-Title {
    param([string]$RuleId)

    $words = ($RuleId -split '[-_]+' | ForEach-Object {
        if ($_ -match '^[a-z]+$') {
            (Get-Culture).TextInfo.ToTitleCase($_)
        } else {
            $_
        }
    })
    return ($words -join ' ')
}

foreach ($directory in Get-ChildItem -Path $RuleRoot -Directory) {
    $preferredKqlPath = Join-Path $directory.FullName 'rule.kql'
    $kqlFiles = @(
        if (Test-Path $preferredKqlPath) {
            Get-Item $preferredKqlPath
        } else {
            Get-ChildItem -Path $directory.FullName -Filter '*.kql' -File
        }
    )
    if ($kqlFiles.Count -ne 1) {
        if ($kqlFiles.Count -eq 0) {
            Write-Error "No KQL file found in $($directory.FullName)"
        } else {
            Write-Error "Rule directory $($directory.FullName) must contain exactly one KQL file"
        }
        continue
    }
    $kqlPath = $kqlFiles[0].FullName
    $metadataPath = Join-Path $directory.FullName 'metadata.json'

    if (-not (Test-Path $kqlPath) -or (Test-Path $metadataPath)) {
        continue
    }

    $kql = (Get-Content $kqlPath -Raw).Trim()
    $title = Get-Title -RuleId $directory.Name

    $table = if ($kql -match '^\s*([A-Za-z][A-Za-z0-9_]*)') { $Matches[1] } else { 'DeviceInfo' }
    $lowerKql = $kql.ToLowerInvariant()

    $severity = if ($lowerKql -match 'disable|tamper|persist|credential|lsass|admin|download|ransom') { 'High' } else { 'Medium' }

    $metadata = [ordered]@{
        id = $directory.Name
        displayName = $title
        description = "Detects activity identified by the $table query. Generated draft; human review is required."
        severity = $severity
        enabled = $true
        queryTimeRange = 'PT1H'
        schedule = 'PT1H'
        mitre = @()
        entities = [ordered]@{}
        owner = 'security-detection-team'
        criticality = 'Medium'
        reviewCadence = 'P90D'
        metadataApproved = $false
    }

    if ($Write) {
        if (-not $PSCmdlet.ShouldProcess($metadataPath, 'Create generated metadata draft')) {
            continue
        }
        $metadata | ConvertTo-Json -Depth 10 | Set-Content -Path $metadataPath -Encoding utf8
    } else {
        Write-Output ($metadata | ConvertTo-Json -Depth 10 -Compress)
    }
    $generatedCount++
}

if ($generatedCount -eq 0) {
    Write-Output 'No missing metadata drafts to generate.'
}
