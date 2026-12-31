[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [switch]$Write
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/DefenderMetadata.ps1"
$generatedCount = 0

function Get-ProjectedEntity {
    param([string]$Query)

    $entities = [ordered]@{}
    # Only a final, explicit list of column names establishes the output locally.
    $projection = [regex]::Match($Query, '(?is)\|\s*project\s+([a-z_]\w*(?:\s*,\s*[a-z_]\w*)*)\s*$')
    if (-not $projection.Success) { return $entities }

    $columns = @($projection.Groups[1].Value -split '\s*,\s*')
    $definitions = @(
        @{ Entity = 'accounts'; Fields = @{ AccountObjectId = 'aadUserIdColumn'; AccountUpn = 'upnColumn'; AccountSid = 'sidColumn'; AccountName = 'nameColumn'; AccountDomain = 'ntDomainColumn' } },
        @{ Entity = 'hosts'; Fields = @{ DeviceId = 'deviceIdColumn'; DeviceName = 'nameColumn' } },
        @{ Entity = 'ips'; Fields = @{ IPAddress = 'addressColumn' } },
        @{ Entity = 'files'; Fields = @{ FileName = 'nameColumn'; SHA1 = 'sha1Column'; SHA256 = 'sha256Column' } },
        @{ Entity = 'urls'; Fields = @{ RemoteUrl = 'addressColumn' } }
    )
    foreach ($definition in $definitions) {
        $mapping = [ordered]@{}
        foreach ($column in $columns) {
            if ($definition.Fields.ContainsKey($column)) {
                $mapping[$definition.Fields[$column]] = $column
            }
        }
        if ($mapping.Count -gt 0) { $entities[$definition.Entity] = @($mapping) }
    }
    return $entities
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
    $proposalPath = Join-Path $directory.FullName 'metadata.proposal.json'
    if (Test-Path $proposalPath -PathType Leaf) {
        $metadata = Get-Content $proposalPath -Raw | ConvertFrom-Json -AsHashtable
        if ($metadata.id -cne $directory.Name) {
            throw "Metadata proposal ID must match '$($directory.Name)'."
        }
    } else {
        $title = $null
        $description = $null
        $mitre = @()
        $projectionPattern = '\s*\|\s*project\s+[a-z_]\w*(?:\s*,\s*[a-z_]\w*)*\s*\z'
        $powerShellPattern = '(?is)\A\s*DeviceProcessEvents\s*\|\s*where\s+Timestamp\s*>\s*ago\s*\(\s*1h\s*\)' +
            '\s*\|\s*where\s+FileName\s*=~\s*["'']powershell\.exe["'']' +
            '\s*\|\s*where\s+ProcessCommandLine\s+has_any\s*\(\s*["'']Invoke-WebRequest["'']\s*,\s*["'']DownloadString["'']\s*,\s*["'']IEX["'']\s*\)' +
            $projectionPattern
        $signInPattern = '(?is)\A\s*SigninLogs\s*\|\s*where\s+TimeGenerated\s*>\s*ago\s*\(\s*1h\s*\)' +
            '\s*\|\s*where\s+ResultType\s*==\s*["'']50126["'']' +
            '\s*\|\s*summarize\s+FailedPrincipalCount\s*=\s*dcount\s*\(\s*UserPrincipalName\s*\)\s+by\s+bin\s*\(\s*TimeGenerated\s*,\s*\d+[mh]\s*\)\s*,\s*IPAddress' +
            '\s*\|\s*where\s+FailedPrincipalCount\s*>=\s*(?<threshold>\d{1,9})' + $projectionPattern
        $signInMatch = [regex]::Match($kql, $signInPattern)
        if ($kql -match $powerShellPattern) {
            $title = 'PowerShell Download or Execution Commands'
            $description = 'Finds PowerShell processes whose command lines contain Invoke-WebRequest, DownloadString, or IEX.'
            $mitre = @(@{ tactic = 'Execution'; technique = 'T1059.001' })
        } elseif ($signInMatch.Success -and [int]$signInMatch.Groups['threshold'].Value -ge 3) {
            $title = 'Potential Multiple Account Sign-In Spray'
            $description = 'Finds IP addresses associated with sign-in result codes affecting multiple user principal names within a time window.'
            $mitre = @(@{ tactic = 'Credential Access'; technique = 'T1110.003' })
        } else {
            throw "Cannot safely infer detection intent for '$($directory.Name)'. Create metadata.proposal.json with reviewed metadata, then rerun generation."
        }

        $metadata = [ordered]@{
            id = $directory.Name
            displayName = $title
            description = $description
            severity = 'Medium'
            enabled = $true
            queryTimeRange = 'PT1H'
            schedule = 'PT1H'
            mitre = $mitre
            entities = Get-ProjectedEntity -Query $kql
            owner = 'security-detection-team'
            criticality = 'Medium'
            reviewCadence = 'P90D'
            alertTitle = $title
            recommendedActions = 'Investigate the matching event, affected entities, and related activity to determine whether it is malicious.'
        }
    }

    $attackTactics = @('Reconnaissance', 'Resource Development', 'Initial Access', 'Execution',
        'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access',
        'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact')
    foreach ($mapping in $metadata.mitre) {
        if ($attackTactics -cnotcontains $mapping.tactic) {
            throw "Metadata for '$($directory.Name)' contains an unknown ATT&CK tactic '$($mapping.tactic)'."
        }
    }

    $metadataJson = $metadata | ConvertTo-Json -Depth 20
    Test-DefenderMetadata -Metadata ([pscustomobject]$metadata) -Query $kql -RuleId $directory.Name
    if ($metadata.description -match '(?i)^detects activity identified by the .* query') {
        throw "Metadata for '$($directory.Name)' contains a generic description."
    }
    if (-not (Test-Json -Json $metadataJson -SchemaFile "$PSScriptRoot/../schemas/rule.metadata.schema.json" -ErrorAction Stop)) {
        throw "Metadata for '$($directory.Name)' does not conform to the metadata schema."
    }

    if ($Write) {
        if (-not $PSCmdlet.ShouldProcess($metadataPath, 'Create generated metadata draft')) {
            continue
        }
        $metadataJson | Set-Content -Path $metadataPath -Encoding utf8
    } else {
        Write-Output ($metadata | ConvertTo-Json -Depth 20 -Compress)
    }
    $generatedCount++
}

if ($generatedCount -eq 0) {
    Write-Output 'No missing metadata drafts to generate.'
}
