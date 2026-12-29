[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Pester mocks run in a separate module scope; test state is removed after the suite.')]
param()

BeforeAll {
    $script:deployScript = Join-Path $PSScriptRoot '..\Deploy-DefenderRule.ps1'
    $script:repoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
    $script:envNames = @('DEFENDER_ACCESS_TOKEN', 'DEFENDER_HUNTING_ACCESS_TOKEN',
        'DEFENDER_DEPLOYMENT_URL', 'DEFENDER_ADVANCED_HUNTING_URL',
        'DEFENDER_DEPLOYMENT_ENABLED', 'DEFENDER_RULE_STATE_PATH')
    $script:savedEnv = @{}
    foreach ($name in $script:envNames) {
        $script:savedEnv[$name] = [Environment]::GetEnvironmentVariable($name)
    }
}

Describe 'New Defender rule deployment' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path $script:root | Out-Null
        Copy-Item (Join-Path $script:repoRoot 'rules\password-spray-01') $script:root -Recurse
        $env:DEFENDER_ACCESS_TOKEN = 'test'
        $env:DEFENDER_HUNTING_ACCESS_TOKEN = 'test'
        $env:DEFENDER_DEPLOYMENT_URL = 'https://test.invalid/rules'
        $env:DEFENDER_ADVANCED_HUNTING_URL = 'https://test.invalid/hunting'
        $env:DEFENDER_DEPLOYMENT_ENABLED = 'true'
        $env:DEFENDER_RULE_STATE_PATH = Join-Path $script:root 'previous.json'
        $global:deploymentTest = @{ deployed = $null; mismatch = ''; missingColumn = $false }

        Mock Invoke-RestMethod {
            param($Method, $Uri, $Body)
            if ($Uri -eq 'https://test.invalid/hunting') {
                if ($global:deploymentTest.missingColumn) {
                    return @{ Schema = @(@{ Name = 'Other'; Type = 'String' }) }
                }
                return @{ Schema = @(@{ Name = 'IPAddress'; Type = 'String' }) }
            }
            if ($Method -eq 'Post') {
                $global:deploymentTest.deployed = $Body | ConvertFrom-Json
                return $global:deploymentTest.deployed
            }
            if ($Method -eq 'Get' -and -not $global:deploymentTest.deployed) {
                $exception = [System.Exception]::new('Rule not found')
                $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 404 })
                throw $exception
            }
            if ($Method -eq 'Get') {
                if ($global:deploymentTest.mismatch -eq 'severity') {
                    $global:deploymentTest.deployed.detectionAction.alertTemplate.severity = 'low'
                } elseif ($global:deploymentTest.mismatch -eq 'entity') {
                    $global:deploymentTest.deployed.detectionAction.alertTemplate.entityMappings.ips[0].addressColumn = 'Other'
                } elseif ($global:deploymentTest.mismatch -eq 'extraEntityField') {
                    $global:deploymentTest.deployed.detectionAction.alertTemplate.entityMappings.ips[0] |
                        Add-Member -NotePropertyName scopeColumn -NotePropertyValue 'Other'
                } elseif ($global:deploymentTest.mismatch -eq 'mitre') {
                    $global:deploymentTest.deployed.detectionAction.alertTemplate.tactics[0].techniques[0].subTechniques[0] = 'T1110.001'
                }
                return $global:deploymentTest.deployed
            }
            throw "Unexpected request: $Method $Uri"
        }
    }

    It 'creates a rule with the approved Graph mapping and verifies the returned settings' {
        & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root | Out-Null
        $global:deploymentTest.deployed.schedule.frequency | Should -Be 'PT1H'
        $global:deploymentTest.deployed.detectionAction.alertTemplate.entityMappings.ips[0].addressColumn |
            Should -Be 'IPAddress'
        $global:deploymentTest.deployed.detectionAction.alertTemplate.tactics[0].techniques[0].subTechniques[0] |
            Should -Be 'T1110.003'
    }

    It 'rejects a created rule when Defender returns different metadata' {
        $global:deploymentTest.mismatch = 'severity'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root } |
            Should -Throw '*does not match the approved metadata*'
        $global:deploymentTest.deployed | Should -Not -BeNullOrEmpty
    }

    It 'rejects a created rule when Defender returns a different entity mapping' {
        $global:deploymentTest.mismatch = 'entity'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root } |
            Should -Throw '*mappings do not match*'
    }

    It 'rejects an additional non-null entity field returned by Defender' {
        $global:deploymentTest.mismatch = 'extraEntityField'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root } |
            Should -Throw '*mappings do not match*'
    }

    It 'rejects a created rule when Defender returns a different MITRE mapping' {
        $global:deploymentTest.mismatch = 'mitre'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root } |
            Should -Throw '*MITRE mappings do not match*'
    }

    It 'does not create a rule when an entity column is missing from the hunting schema' {
        $global:deploymentTest.missingColumn = $true
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root } |
            Should -Throw '*missing or ambiguous output column*'
        $global:deploymentTest.deployed | Should -BeNullOrEmpty
    }

    AfterAll {
        foreach ($name in $script:envNames) {
            [Environment]::SetEnvironmentVariable($name, $script:savedEnv[$name])
        }
        Remove-Variable -Name deploymentTest -Scope Global -ErrorAction SilentlyContinue
    }
}
