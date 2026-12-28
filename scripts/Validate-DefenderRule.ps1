[CmdletBinding()]
param(
    [string]$RuleRoot = "$PSScriptRoot/../rules"
)

$ErrorActionPreference = 'Stop'
$failed = $false
$ruleDirectories = Get-ChildItem -Path $RuleRoot -Directory

if ($ruleDirectories.Count -eq 0) {
    Write-Error "No rule directories found under $RuleRoot"
}

foreach ($directory in $ruleDirectories) {
    $metadataPath = Join-Path $directory.FullName 'metadata.json'
    $preferredKqlPath = Join-Path $directory.FullName 'rule.kql'
    $kqlFiles = @(
        if (Test-Path $preferredKqlPath) {
            Get-Item $preferredKqlPath
        } else {
            Get-ChildItem -Path $directory.FullName -Filter '*.kql' -File
        }
    )
    $kqlPath = if ($kqlFiles.Count -eq 1) { $kqlFiles[0].FullName } else { $null }

    if (-not $kqlPath) {
        Write-Output "::error::$directory must contain exactly one .kql file"
        $failed = $true
        continue
    }
    if (-not (Test-Path $metadataPath)) {
        & "$PSScriptRoot/New-DefenderRuleMetadata.ps1" -RuleRoot $RuleRoot -Write
        if (-not (Test-Path $metadataPath)) {
            Write-Output "::error::$directory/metadata.json could not be generated"
            $failed = $true
            continue
        }
        Write-Output "::warning::$directory/metadata.json was generated from the KQL file and requires human approval"
    }

    try {
        $metadata = Get-Content $metadataPath -Raw | ConvertFrom-Json
    } catch {
        Write-Output "::error::Invalid JSON in ${metadataPath}: $($_.Exception.Message)"
        $failed = $true
        continue
    }

    $required = @('id','displayName','description','severity','enabled','queryTimeRange','schedule','mitre','entities','owner','criticality','reviewCadence','metadataApproved')
    foreach ($name in $required) {
        if (-not ($metadata.PSObject.Properties.Name -contains $name)) {
            Write-Output "::error::$metadataPath is missing required property '$name'"
            $failed = $true
        }
    }

    if ($metadata.id -ne $directory.Name) {
        Write-Output "::error::metadata id '$($metadata.id)' must match directory '$($directory.Name)'"
        $failed = $true
    }
    if ($metadata.id -notmatch '^[a-z0-9][a-z0-9-]*$') {
        Write-Output "::error::metadata id '$($metadata.id)' is not a valid rule id"
        $failed = $true
    }
    if (@('Informational','Low','Medium','High') -notcontains $metadata.severity) {
        Write-Output "::error::Invalid severity '$($metadata.severity)'"
        $failed = $true
    }
    if ($metadata.queryTimeRange -notmatch '^PT[0-9]+[HM]$') {
        Write-Output "::error::Invalid queryTimeRange '$($metadata.queryTimeRange)'"
        $failed = $true
    }
    if ($metadata.schedule -notmatch '^PT([0-9]+H|[0-9]+M)$') {
        Write-Output "::error::Invalid schedule '$($metadata.schedule)'"
        $failed = $true
    }
    if ($metadata.metadataApproved -ne $true) {
        Write-Output "::error::$metadataPath metadataApproved must be true after human review"
        $failed = $true
    }

    $kql = (Get-Content $kqlPath -Raw).Trim()
    if ($kql.Length -lt 20) {
        Write-Output "::error::KQL query is empty or too short"
        $failed = $true
    }
    if ($kql -match '(?i)\b(create|alter|drop|delete|ingest|externaldata)\b') {
        Write-Output "::error::KQL query contains a prohibited mutating or external operator"
        $failed = $true
    }

    $kqlWithoutComments = $kql
    $kqlWithoutComments = [regex]::Replace($kqlWithoutComments, '(?ms)/\*.*?\*/', '')
    $kqlWithoutComments = [regex]::Replace($kqlWithoutComments, '(?m)^//.*$', '')
    $kqlWithoutComments = $kqlWithoutComments.Trim()

    $firstToken = (($kqlWithoutComments -split '\s+', 2)[0]).TrimEnd(';')
    if ($firstToken -notmatch '(?i)^let$|^union$|^[A-Za-z][A-Za-z0-9_]*$') {
        Write-Output "::error::KQL query must start with a let declaration or table name"
        $failed = $true
    }
}

if ($failed) {
    exit 1
}

Write-Output "Validated $($ruleDirectories.Count) Defender rule(s)"
