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

    $mitre = @()
    if ($lowerKql -match 'powershell|pwsh|cmd\.exe|wscript|cscript') {
        $mitre += [pscustomobject]@{ tactic = 'Execution'; technique = 'T1059.001' }
    }
    if ($lowerKql -match 'download|string|invoke-webrequest|curl|wget|bitsadmin|certutil') {
        $mitre += [pscustomobject]@{ tactic = 'Command and Control'; technique = 'T1105' }
    }
    if ($lowerKql -match 'process.*start|processcreation|deviceprocessevents') {
        $mitre += [pscustomobject]@{ tactic = 'Execution'; technique = 'T1059' }
    }
    if ($mitre.Count -eq 0) {
        $mitre = @([pscustomobject]@{ tactic = 'Discovery'; technique = 'T1082' })
    }

    $entities = @()
    if ($lowerKql -match 'accountname|account|userprincipalname|initiatingaccount') { $entities += 'Account' }
    if ($lowerKql -match 'devicename|hostname|deviceid') { $entities += 'Host' }
    if ($lowerKql -match 'filename|process|sha1|sha256') { $entities += 'Process' }
    if ($lowerKql -match 'ipaddress|localip|remoteip') { $entities += 'IP' }
    if ($lowerKql -match 'url|domain|destination') { $entities += 'URL' }
    if ($lowerKql -match 'filename|filepath|folderpath') { $entities += 'File' }
    if ($entities.Count -eq 0) { $entities = @('Host') }
    $entities = @($entities | Sort-Object -Unique)

    $severity = if ($lowerKql -match 'disable|tamper|persist|credential|lsass|admin|download|ransom') { 'High' } else { 'Medium' }

    $metadata = [ordered]@{
        id = $directory.Name
        displayName = $title
        description = "Detects activity identified by the $table query. Generated draft; human review is required."
        severity = $severity
        enabled = $true
        queryTimeRange = 'PT1H'
        schedule = 'PT1H'
        mitre = $mitre
        entities = $entities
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
