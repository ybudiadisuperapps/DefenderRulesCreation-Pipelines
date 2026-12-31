[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RuleId,
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [string]$SnapshotPath = "$PSScriptRoot/../.defender/metadata-snapshot.json",
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/DefenderMetadata.ps1"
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
$metadataJson = Get-Content $metadataPath -Raw
if (-not (Test-Json -Json $metadataJson -SchemaFile "$PSScriptRoot/../schemas/rule.metadata.schema.json" -ErrorAction Stop)) {
    throw "Rule '$RuleId' metadata does not conform to the schema."
}
$metadata = $metadataJson | ConvertFrom-Json
$query = (Get-Content $kqlPath -Raw).Trim()
Test-DefenderMetadata -Metadata $metadata -Query $query -RuleId $RuleId

$alertSeverity = ([string]$metadata.severity).ToLowerInvariant()
if ($alertSeverity -eq 'informational') { $alertSeverity = 'informational' }

$tactics = @(
    foreach ($tacticGroup in @($metadata.mitre | Group-Object tactic)) {
        $techniques = @(
            foreach ($techniqueGroup in @($tacticGroup.Group | Group-Object { ($_.technique -split '\.')[0] })) {
                $subTechniques = @($techniqueGroup.Group | Where-Object { $_.technique -match '\.' } | ForEach-Object { $_.technique } | Sort-Object -Unique)
                $technique = [ordered]@{ technique = $techniqueGroup.Name }
                if ($subTechniques.Count -gt 0) { $technique.subTechniques = $subTechniques }
                $technique
            }
        )
        [ordered]@{ tactic = $tacticGroup.Name; techniques = $techniques }
    }
)

$payload = [ordered]@{
    '@odata.type' = '#microsoft.graph.security.detectionRule'
    id = $metadata.id
    displayName = $metadata.displayName
    description = $metadata.description
    status = if ([bool]$metadata.enabled) { 'enabled' } else { 'disabled' }
    queryCondition = [ordered]@{
        '@odata.type' = '#microsoft.graph.security.queryCondition'
        queryText = $query
    }
    schedule = [ordered]@{
        '@odata.type' = '#microsoft.graph.security.ruleSchedule'
        frequency = $metadata.schedule
    }
    detectionAction = [ordered]@{
        '@odata.type' = '#microsoft.graph.security.detectionAction'
        alertTemplate = [ordered]@{
            '@odata.type' = '#microsoft.graph.security.alertTemplate'
            title = $metadata.alertTitle
            description = $metadata.description
            severity = $alertSeverity
            recommendedActions = $metadata.recommendedActions
            tactics = $tactics
            entityMappings = $metadata.entities
        }
    }
}

if ($WhatIf) {
    Write-Output "DRY-RUN: $($payload | ConvertTo-Json -Depth 10 -Compress)"
    exit 0
}

. "$PSScriptRoot/Test-DefenderMetadataSnapshot.ps1"
Test-DefenderMetadataSnapshot -SnapshotPath $SnapshotPath -RuleRoot $RuleRoot -RuleId $RuleId | Out-Null
& "$PSScriptRoot/Test-DefenderDeploymentApproval.ps1" -SnapshotPath $SnapshotPath -RuleRoot $RuleRoot `
    -Repository $env:GITHUB_REPOSITORY -CommitSha $env:GITHUB_SHA

$token = $env:DEFENDER_ACCESS_TOKEN
$deployEndpoint = $env:DEFENDER_DEPLOYMENT_URL
$deploymentEnabled = $env:DEFENDER_DEPLOYMENT_ENABLED -in @('true','1','yes')

if (-not $token -or -not $deployEndpoint) {
    throw "DEFENDER_ACCESS_TOKEN and DEFENDER_DEPLOYMENT_URL are required"
}
if (-not $deploymentEnabled) {
    throw "Live Defender deployment is disabled. Confirm the endpoint contract and set DEFENDER_DEPLOYMENT_ENABLED=true."
}

$mappingCount = @($metadata.entities.PSObject.Properties | ForEach-Object { $_.Value }).Count
if ($mappingCount -gt 0) {
    if (-not $env:DEFENDER_HUNTING_ACCESS_TOKEN -or -not $env:DEFENDER_ADVANCED_HUNTING_URL) {
        throw 'DEFENDER_HUNTING_ACCESS_TOKEN and DEFENDER_ADVANCED_HUNTING_URL are required to validate entity output columns.'
    }
    . "$PSScriptRoot/Test-DefenderEntityColumns.ps1"
    $huntingHeaders = @{ Authorization = "Bearer $env:DEFENDER_HUNTING_ACCESS_TOKEN"; Accept = 'application/json'; 'Content-Type' = 'application/json' }
    $huntingBody = @{ Query = $query } | ConvertTo-Json -Compress
    try {
        $huntingResponse = Invoke-RestMethod -Method Post -Uri $env:DEFENDER_ADVANCED_HUNTING_URL -Headers $huntingHeaders -Body $huntingBody -TimeoutSec 300
    } catch {
        $details = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        throw "Unable to validate output columns for rule '$RuleId': $($_.Exception.Message) Response: $details"
    }
    if ($null -eq $huntingResponse.Schema) { throw "Advanced Hunting returned no output schema for rule '$RuleId'." }
    Test-DefenderEntityColumns -Entities $metadata.entities -Schema @($huntingResponse.Schema) -RuleId $RuleId
}

$headers = @{ Authorization = "Bearer $token"; Accept = 'application/json'; 'Content-Type' = 'application/json' }
$previousStatePath = if ($env:DEFENDER_RULE_STATE_PATH) { $env:DEFENDER_RULE_STATE_PATH } else { Join-Path $env:GITHUB_WORKSPACE "previous-$RuleId.json" }
$previous = $null
try {
    $previous = Invoke-RestMethod -Method Get -Uri "$deployEndpoint/$RuleId" -Headers $headers -TimeoutSec 60
    $previous | ConvertTo-Json -Depth 10 | Set-Content -Path $previousStatePath -Encoding utf8
} catch {
    if ($_.Exception.Response.StatusCode -ne 404) {
        throw "Unable to retrieve previous rule state for '$RuleId': $($_.Exception.Message)"
    }
    Write-Output "No previous rule state was available for $RuleId"
}

$jsonBody = $payload | ConvertTo-Json -Depth 10 -Compress

if ($null -ne $previous) {
    $updatePayload = $payload
    $updatePayload.Remove('id')
    $updatePayload.Remove('@odata.type')
    $updateJsonBody = $updatePayload | ConvertTo-Json -Depth 10 -Compress
    try {
        Invoke-RestMethod `
            -Method Patch `
            -Uri "$deployEndpoint/$RuleId" `
            -Headers $headers `
            -Body $updateJsonBody `
            -TimeoutSec 300 | Out-Null
    } catch {
        $statusCode = $_.Exception.Response.StatusCode
        $details = $_.ErrorDetails.Message
        throw "Defender rule update failed for '$RuleId' using PATCH '$deployEndpoint/$RuleId'. Status: $statusCode. Response: $details"
    }
    Write-Output "Updated $RuleId"
} else {
    try {
        Invoke-RestMethod `
            -Method Post `
            -Uri $deployEndpoint `
            -Headers $headers `
            -Body $jsonBody `
            -TimeoutSec 300 | Out-Null
    } catch {
        $statusCode = $_.Exception.Response.StatusCode
        $details = $_.ErrorDetails.Message
        throw "Defender rule creation failed for '$RuleId' using POST '$deployEndpoint'. Status: $statusCode. Response: $details"
    }
    Write-Output "Created $RuleId"
}

$deployed = Invoke-RestMethod -Method Get -Uri "$deployEndpoint/$RuleId" -Headers $headers -TimeoutSec 60
$actualTemplate = $deployed.detectionAction.alertTemplate
if ($null -eq $actualTemplate) { throw "Deployed rule '$RuleId' has no alert template." }

if ($null -ne $deployed) {
    $expectedStatus = if ([bool]$metadata.enabled) { 'enabled' } else { 'disabled' }
    # Graph normalizes Duration values (for example PT24H is returned as P1D) and may change line endings.
    $toDuration = { param($Value) try { [Xml.XmlConvert]::ToTimeSpan([string]$Value) } catch { [string]$Value } }
    $toQuery = { param($Value) ([string]$Value -replace "`r`n", "`n").Trim() }
    $comparisons = @(
        @{ Field = 'id'; Expected = $metadata.id; Actual = $deployed.id }
        @{ Field = 'displayName'; Expected = $metadata.displayName; Actual = $deployed.displayName }
        @{ Field = 'description'; Expected = $metadata.description; Actual = $deployed.description }
        @{ Field = 'status'; Expected = $expectedStatus; Actual = $deployed.status; IgnoreCase = $true }
        @{ Field = 'queryCondition.queryText'; Expected = (& $toQuery $query); Actual = (& $toQuery $deployed.queryCondition.queryText) }
        @{ Field = 'schedule.frequency'; Expected = (& $toDuration $metadata.schedule); Actual = (& $toDuration $deployed.schedule.frequency); Display = "$($metadata.schedule) vs $($deployed.schedule.frequency)" }
        @{ Field = 'alertTemplate.title'; Expected = $metadata.alertTitle; Actual = $actualTemplate.title }
        @{ Field = 'alertTemplate.description'; Expected = $metadata.description; Actual = $actualTemplate.description }
        @{ Field = 'alertTemplate.recommendedActions'; Expected = $metadata.recommendedActions; Actual = $actualTemplate.recommendedActions }
        @{ Field = 'alertTemplate.severity'; Expected = $alertSeverity; Actual = $actualTemplate.severity; IgnoreCase = $true }
    )
    $mismatches = @(
        foreach ($comparison in $comparisons) {
            $equal = if ($comparison.IgnoreCase) { $comparison.Expected -eq $comparison.Actual } else { $comparison.Expected -ceq $comparison.Actual }
            if (-not $equal) {
                $detail = if ($comparison.Display) { $comparison.Display }
                    elseif ($comparison.Field -eq 'queryCondition.queryText') { "expected $(([string]$comparison.Expected).Length) chars, got $(([string]$comparison.Actual).Length) chars" }
                    else { "expected '$($comparison.Expected)', got '$($comparison.Actual)'" }
                "$($comparison.Field): $detail"
            }
        }
    )
    if ($mismatches.Count -gt 0) {
        throw "Deployed rule '$RuleId' does not match the approved metadata or query. Review the rule in Defender. Differences: $($mismatches -join '; ')"
    }
}

$expectedTechniques = @($metadata.mitre | ForEach-Object { "$($_.tactic)|$($_.technique)" } | Sort-Object -Unique)
$actualTechniques = @(
    foreach ($tactic in $actualTemplate.tactics) {
        foreach ($technique in $tactic.techniques) {
            $subTechniques = @($technique.subTechniques | Where-Object { $_ })
            if ($subTechniques.Count -gt 0) {
                foreach ($subTechnique in $subTechniques) { "$($tactic.tactic)|$subTechnique" }
                $parent = "$($tactic.tactic)|$($technique.technique)"
                if ($expectedTechniques -ccontains $parent) { $parent }
            } else {
                "$($tactic.tactic)|$($technique.technique)"
            }
        }
    }
)
$actualTechniques = @($actualTechniques | Sort-Object -Unique)
if (($expectedTechniques -join "`n") -cne ($actualTechniques -join "`n")) {
    throw "Deployed rule '$RuleId' MITRE mappings do not match the approved metadata."
}

$entityTypes = @('accounts', 'hosts', 'ips', 'files', 'processes', 'urls', 'mailboxes',
    'registryValues', 'azureResources', 'amazonResources', 'googleCloudResources',
    'cloudApplications', 'dns', 'mailClusters', 'mailMessages', 'oAuthApplications', 'securityGroups')
# Graph may return unset column properties as empty strings; only populated columns are meaningful.
$toMappingColumns = {
    param($mapping)
    $columns = [ordered]@{}
    foreach ($property in @($mapping.PSObject.Properties | Sort-Object Name)) {
        if ($property.Name -ne '@odata.type' -and -not [string]::IsNullOrWhiteSpace([string]$property.Value)) {
            $columns[$property.Name] = [string]$property.Value
        }
    }
    $columns
}
foreach ($entityType in $entityTypes) {
    $expectedMappings = @(@($metadata.entities.$entityType) | Where-Object { $null -ne $_ } | ForEach-Object { & $toMappingColumns $_ })
    $actualMappings = @(@($actualTemplate.entityMappings.$entityType) | Where-Object { $null -ne $_ } | ForEach-Object { & $toMappingColumns $_ })
    $actualMappings = @($actualMappings | Where-Object { $_.Count -gt 0 })
    $describe = "expected $(ConvertTo-Json @($expectedMappings) -Depth 5 -Compress), got $(ConvertTo-Json @($actualMappings) -Depth 5 -Compress)"
    if ($expectedMappings.Count -ne $actualMappings.Count) {
        throw "Deployed rule '$RuleId' $entityType mapping count does not match the approved metadata: $describe"
    }
    foreach ($expected in $expectedMappings) {
        $matchingMappings = @($actualMappings | Where-Object {
            $actual = $_
            @($expected.Keys | Where-Object { $actual[$_] -cne $expected[$_] }).Count -eq 0
        })
        if ($matchingMappings.Count -ne 1) {
            throw "Deployed rule '$RuleId' $entityType mappings do not match the approved metadata: $describe"
        }
        $extraColumns = @($matchingMappings[0].Keys | Where-Object { -not $expected.Contains($_) })
        if ($extraColumns.Count -gt 0) {
            Write-Warning "Defender added $entityType mapping columns not in the approved metadata for '$RuleId': $(@($extraColumns | ForEach-Object { "$_=$($matchingMappings[0][$_])" }) -join ', ')"
        }
    }
}
Write-Output "Verified deployed MITRE and entity mappings for $RuleId"
$deployed | ConvertTo-Json -Depth 15 -Compress
