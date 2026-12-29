[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Test-DefenderEntityColumns.ps1"
$root = Join-Path ([System.IO.Path]::GetTempPath()) ("defender-mapping-test-" + [guid]::NewGuid())
$repositoryRoot = (Resolve-Path "$PSScriptRoot/..").Path
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $draftRoot = Join-Path $root 'drafts'
    $draftDirectory = Join-Path $draftRoot 'new-rule'
    New-Item -ItemType Directory -Path $draftDirectory -Force | Out-Null
    Copy-Item (Join-Path $repositoryRoot 'rules/example-suspicious-powershell/rule.kql') $draftDirectory
    & "$PSScriptRoot/New-DefenderRuleMetadata.ps1" -RuleRoot $draftRoot -Write
    $draft = Get-Content (Join-Path $draftDirectory 'metadata.json') -Raw | ConvertFrom-Json
    if ($draft.metadataApproved -ne $false -or
        $draft.mitre[0].technique -ne 'T1059.001' -or
        $draft.entities.hosts[0].deviceIdColumn -ne 'DeviceId' -or
        $draft.description -notmatch 'Invoke-WebRequest') {
        throw 'New PowerShell metadata draft does not match the query.'
    }

    foreach ($ruleId in @('password-spray-01', 'example-suspicious-powershell', 'KQL0001', 'KQL0002')) {
        Copy-Item -Path (Join-Path $repositoryRoot "rules/$ruleId") -Destination $root -Recurse
        $metadataPath = Join-Path $root "$ruleId/metadata.json"
        $metadata = Get-Content $metadataPath -Raw | ConvertFrom-Json
        $metadata.metadataApproved = $true
        $metadata | ConvertTo-Json -Depth 20 | Set-Content $metadataPath -Encoding utf8

        $output = & pwsh -NoProfile -File "$PSScriptRoot/Deploy-DefenderRule.ps1" -RuleId $ruleId -RuleRoot $root -WhatIf
        if ($LASTEXITCODE -ne 0 -or $output -notmatch '^DRY-RUN: ') { throw "Dry-run failed for $ruleId" }
        $payload = ($output -replace '^DRY-RUN: ', '') | ConvertFrom-Json
        $template = $payload.detectionAction.alertTemplate
        switch ($ruleId) {
            'password-spray-01' {
                if ($template.tactics[0].tactic -ne 'Credential Access' -or
                    $template.tactics[0].techniques[0].technique -ne 'T1110' -or
                    $template.tactics[0].techniques[0].subTechniques[0] -ne 'T1110.003' -or
                    $template.entityMappings.ips[0].addressColumn -ne 'IPAddress') {
                    throw 'Password spray mappings are incorrect.'
                }
            }
            'example-suspicious-powershell' {
                if ($template.entityMappings.hosts[0].deviceIdColumn -ne 'DeviceId' -or
                    $template.entityMappings.accounts[0].nameColumn -ne 'AccountName' -or
                    $template.entityMappings.files[0].nameColumn -ne 'FileName' -or
                    $template.tactics[0].techniques[0].subTechniques[0] -ne 'T1059.001') {
                    throw 'PowerShell mappings are incorrect.'
                }
            }
            'KQL0001' {
                $execution = @($template.tactics | Where-Object tactic -eq 'Execution')
                if ($execution.Count -ne 1 -or $execution[0].techniques.Count -ne 1 -or
                    $execution[0].techniques[0].technique -ne 'T1059' -or
                    @($execution[0].techniques[0].subTechniques).Count -ne 2) {
                    throw 'Related ATT&CK subtechniques were not grouped correctly.'
                }
            }
            'KQL0002' {
                if (@($template.tactics).Count -ne 0 -or @($template.entityMappings.PSObject.Properties).Count -ne 0) {
                    throw 'Sample query must not invent mappings.'
                }
            }
        }
    }

    $metadataPath = Join-Path $root 'password-spray-01/metadata.json'
    $metadata = Get-Content $metadataPath -Raw | ConvertFrom-Json
    $metadata.entities.ips[0].addressColumn = 'not a column'
    $metadata | ConvertTo-Json -Depth 20 | Set-Content $metadataPath -Encoding utf8
    if (Test-Json -Json (Get-Content $metadataPath -Raw) -SchemaFile "$repositoryRoot/schemas/rule.metadata.schema.json" -ErrorAction SilentlyContinue) {
        throw 'Invalid entity column was accepted.'
    }

    $entities = '{"ips":[{"addressColumn":"IPAddress"}]}' | ConvertFrom-Json
    Test-DefenderEntityColumns -Entities $entities -RuleId 'test' -Schema @(@{ Name = 'IPAddress'; Type = 'String' })
    foreach ($schema in @(
        ,@(@{ Name = 'Other'; Type = 'String' })
        ,@(@{ Name = 'IPAddress'; Type = 'Dynamic' })
    )) {
        $rejected = $false
        try { Test-DefenderEntityColumns -Entities $entities -RuleId 'test' -Schema $schema } catch { $rejected = $true }
        if (-not $rejected) { throw 'Invalid output schema was accepted.' }
    }

    $metadata = Get-Content $metadataPath -Raw | ConvertFrom-Json
    $metadata.entities.ips[0].addressColumn = 'IPAddress'
    $metadata | ConvertTo-Json -Depth 20 | Set-Content $metadataPath -Encoding utf8
    $envNames = @('DEFENDER_ACCESS_TOKEN', 'DEFENDER_HUNTING_ACCESS_TOKEN', 'DEFENDER_DEPLOYMENT_URL',
        'DEFENDER_ADVANCED_HUNTING_URL', 'DEFENDER_DEPLOYMENT_ENABLED', 'DEFENDER_RULE_STATE_PATH',
        'DEFENDER_TEST_MISMATCH')
    $savedEnv = @{}
    foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }
    try {
        $env:DEFENDER_ACCESS_TOKEN = 'test'
        $env:DEFENDER_HUNTING_ACCESS_TOKEN = 'test'
        $env:DEFENDER_DEPLOYMENT_URL = 'https://test.invalid/rules'
        $env:DEFENDER_ADVANCED_HUNTING_URL = 'https://test.invalid/hunting'
        $env:DEFENDER_DEPLOYMENT_ENABLED = 'true'
        $env:DEFENDER_RULE_STATE_PATH = Join-Path $root 'previous.json'
        function Invoke-RestMethod {
            param($Method, $Uri, $Headers, $Body, $TimeoutSec)
            if ($Uri -eq 'https://test.invalid/hunting') {
                return @{ Schema = @(@{ Name = 'IPAddress'; Type = 'String' }) }
            }
            if ($Method -eq 'Patch') {
                $script:mockRule = $Body | ConvertFrom-Json
                return $script:mockRule
            }
            if ($Method -eq 'Get' -and -not $script:mockRule) { return @{ id = 'password-spray-01' } }
            if ($Method -eq 'Get') {
                if ($env:DEFENDER_TEST_MISMATCH -eq 'true') {
                    $script:mockRule.detectionAction.alertTemplate.entityMappings.ips[0].addressColumn = 'Other'
                }
                return $script:mockRule
            }
            throw "Unexpected mock request: $Method $Uri"
        }
        $script:mockRule = $null
        $env:DEFENDER_TEST_MISMATCH = 'false'
        & "$PSScriptRoot/Deploy-DefenderRule.ps1" -RuleId 'password-spray-01' -RuleRoot $root | Out-Null
        $script:mockRule = $null
        $env:DEFENDER_TEST_MISMATCH = 'true'
        $rejected = $false
        try {
            & "$PSScriptRoot/Deploy-DefenderRule.ps1" -RuleId 'password-spray-01' -RuleRoot $root | Out-Null
        } catch { $rejected = $true }
        if (-not $rejected) { throw 'A readback mapping mismatch was accepted.' }
    } finally {
        foreach ($name in $envNames) { [Environment]::SetEnvironmentVariable($name, $savedEnv[$name]) }
    }
    Write-Output 'Metadata mapping tests passed.'
} finally {
    if (Test-Path $root) { Remove-Item -Path $root -Recurse -Force }
}
