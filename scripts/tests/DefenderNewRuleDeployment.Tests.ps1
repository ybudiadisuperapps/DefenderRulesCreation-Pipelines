[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Pester mocks run in a separate module scope; test state is removed after the suite.')]
param()

BeforeAll {
    $script:deployScript = Join-Path $PSScriptRoot '..\Deploy-DefenderRule.ps1'
    $script:repoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
    . "$PSScriptRoot/../DefenderMetadata.ps1"
    $script:envNames = @('DEFENDER_ACCESS_TOKEN', 'DEFENDER_HUNTING_ACCESS_TOKEN',
        'DEFENDER_DEPLOYMENT_URL', 'DEFENDER_ADVANCED_HUNTING_URL',
        'DEFENDER_DEPLOYMENT_ENABLED', 'DEFENDER_RULE_STATE_PATH', 'GITHUB_REPOSITORY', 'GITHUB_SHA', 'GH_TOKEN')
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
        $m = Get-Content "$script:root/password-spray-01/metadata.json" -Raw | ConvertFrom-Json
        $q = Get-Content "$script:root/password-spray-01/rule.kql" -Raw
        $envelope = @{
            version = 1; rules = @(@{ id = 'password-spray-01'; kqlSha256 = Get-DefenderKqlHash $q
                metadata = $m; evidence = @(@{ field = 'mitre/T1110.003'; quote = 'authenticationThreshold = 5'
                    reason = 'The query selects multiple principals by source IP.' }); findings = @() })
        }
        $global:testSnapshotBody = "<!-- defender-metadata:v1 -->`n" + '```json' + "`n" +
            (ConvertTo-DefenderCanonicalJson $envelope) + "`n" + '```' + "`n<!-- /defender-metadata -->"
        $manifest = @{
            version = 1; repository = 'example/detections'; prNumber = 1
            envelopeSha256 = Get-DefenderHash (ConvertTo-DefenderCanonicalJson $envelope)
            rules = @(@{ id = 'password-spray-01'; kqlPath = 'rules/password-spray-01/rule.kql'
                kqlSha256 = Get-DefenderKqlHash $q; metadataSha256 = Get-DefenderHash (ConvertTo-DefenderCanonicalJson $m) })
        }
        $script:snapshotPath = Join-Path $script:root 'snapshot.json'
        $global:testSnapshotJson = ConvertTo-DefenderCanonicalJson $manifest
        Set-Content $script:snapshotPath $global:testSnapshotJson
        $env:GITHUB_REPOSITORY = 'example/detections'
        $env:GITHUB_SHA = 'merge'
        $env:GH_TOKEN = 'test'
        $env:DEFENDER_ACCESS_TOKEN = 'test'
        $env:DEFENDER_HUNTING_ACCESS_TOKEN = 'test'
        $env:DEFENDER_DEPLOYMENT_URL = 'https://test.invalid/rules'
        $env:DEFENDER_ADVANCED_HUNTING_URL = 'https://test.invalid/hunting'
        $env:DEFENDER_DEPLOYMENT_ENABLED = 'true'
        $env:DEFENDER_RULE_STATE_PATH = Join-Path $script:root 'previous.json'
        $global:deploymentTest = @{ deployed = $null; mismatch = ''; missingColumn = $false; noApproval = $false; update = $false }

        Mock Invoke-RestMethod {
            param($Method, $Uri, $Body)
            if ($Uri -match '/pulls/1/reviews') {
                if ($global:deploymentTest.noApproval) { return @() }
                return @(@{ state = 'APPROVED'; commit_id = 'snapshot'; submitted_at = '2026-12-30'; user = @{ login = 'reviewer'; type = 'User' } })
            }
            if ($Uri -match '/check-runs') {
                return @{ check_runs = @(@{ name = 'Validate Defender Metadata Snapshot'; conclusion = 'success'; app = @{ slug = 'github-actions' } }) }
            }
            if ($Uri -match '/contents/\.defender') {
                return @{ type = 'file'; encoding = 'base64'; content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($global:testSnapshotJson)) }
            }
            if ($Uri -match '/commits/snapshot') { return @{ commit = @{ message = 'Freeze Defender metadata for PR #1' } } }
            if ($Uri -match '/pulls/1$') {
                return @{ merged = $true; body = $global:testSnapshotBody; merge_commit_sha = 'merge'; base = @{ ref = 'main' }; head = @{ sha = 'snapshot'; repo = @{ full_name = 'example/detections' } }; user = @{ login = 'author' } }
            }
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
            if ($Method -eq 'Patch') {
                $global:deploymentTest.deployed = $Body | ConvertFrom-Json
                $global:deploymentTest.deployed | Add-Member id 'password-spray-01'
                return $global:deploymentTest.deployed
            }
            if ($Method -eq 'Get' -and -not $global:deploymentTest.deployed) {
                if ($global:deploymentTest.update) { return @{ id = 'password-spray-01' } }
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
                } elseif ($global:deploymentTest.mismatch -eq 'emptyEntityFields') {
                    $global:deploymentTest.deployed.detectionAction.alertTemplate.entityMappings.ips[0] |
                        Add-Member -NotePropertyName scopeColumn -NotePropertyValue ''
                } elseif ($global:deploymentTest.mismatch -eq 'mitre') {
                    $global:deploymentTest.deployed.detectionAction.alertTemplate.tactics[0].techniques[0].subTechniques[0] = 'T1110.001'
                } elseif ($global:deploymentTest.mismatch -eq 'normalized') {
                    $global:deploymentTest.deployed.schedule.frequency = 'PT60M'
                    $global:deploymentTest.deployed.queryCondition.queryText =
                        ($global:deploymentTest.deployed.queryCondition.queryText -replace "`r?`n", "`r`n") + "`r`n"
                }
                return $global:deploymentTest.deployed
            }
            throw "Unexpected request: $Method $Uri"
        }
    }

    It 'creates a rule with the approved Graph mapping and verifies the returned settings' {
        & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath | Out-Null
        $global:deploymentTest.deployed.schedule.frequency | Should -Be 'PT1H'
        $global:deploymentTest.deployed.detectionAction.alertTemplate.entityMappings.ips[0].addressColumn |
            Should -Be 'IPAddress'
        $global:deploymentTest.deployed.detectionAction.alertTemplate.tactics[0].techniques[0].subTechniques[0] |
            Should -Be 'T1110.003'
    }

    It 'rejects a created rule when Defender returns different metadata' {
        $global:deploymentTest.mismatch = 'severity'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Throw "*does not match the approved metadata*alertTemplate.severity: expected 'medium', got 'low'*"
        $global:deploymentTest.deployed | Should -Not -BeNullOrEmpty
    }

    It 'accepts equivalent durations and line endings normalized by Defender' {
        $global:deploymentTest.mismatch = 'normalized'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Not -Throw
    }

    It 'rejects a created rule when Defender returns a different entity mapping' {
        $global:deploymentTest.mismatch = 'entity'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Throw '*ips mappings do not match*expected*"addressColumn":"IPAddress"*got*"addressColumn":"Other"*'
    }

    It 'warns instead of failing when Defender adds an entity column' {
        $global:deploymentTest.mismatch = 'extraEntityField'
        $warnings = $null
        & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath `
            -WarningVariable warnings -WarningAction SilentlyContinue | Out-Null
        "$warnings" | Should -BeLike '*ips mapping columns*scopeColumn=Other*'
    }

    It 'ignores empty entity columns returned by Defender' {
        $global:deploymentTest.mismatch = 'emptyEntityFields'
        $warnings = $null
        & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath `
            -WarningVariable warnings -WarningAction SilentlyContinue | Out-Null
        $warnings | Should -BeNullOrEmpty
    }

    It 'rejects a created rule when Defender returns a different MITRE mapping' {
        $global:deploymentTest.mismatch = 'mitre'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Throw '*MITRE mappings do not match*'
    }

    It 'does not create a rule when an entity column is missing from the hunting schema' {
        $global:deploymentTest.missingColumn = $true
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Throw '*missing or ambiguous output column*'
        $global:deploymentTest.deployed | Should -BeNullOrEmpty
    }

    It 'blocks deployment without independent human review' {
        $global:deploymentTest.noApproval = $true
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Throw '*Independent human approval*'
        $global:deploymentTest.deployed | Should -BeNullOrEmpty
    }

    It 'blocks stale body-only metadata changes before Graph requests' {
        $global:testSnapshotBody = $global:testSnapshotBody.Replace('Potential Entra Password Spray 01', 'Modified Password Spray Metadata')
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Throw '*PR metadata changed*'
        $global:deploymentTest.deployed | Should -BeNullOrEmpty
    }

    It 'verifies alert metadata after updates as well as creates' {
        $global:deploymentTest.update = $true
        $global:deploymentTest.mismatch = 'severity'
        { & $script:deployScript -RuleId 'password-spray-01' -RuleRoot $script:root -SnapshotPath $script:snapshotPath } |
            Should -Throw '*does not match the approved metadata*'
    }

    AfterAll {
        foreach ($name in $script:envNames) {
            [Environment]::SetEnvironmentVariable($name, $script:savedEnv[$name])
        }
        Remove-Variable -Name deploymentTest -Scope Global -ErrorAction SilentlyContinue
        Remove-Variable -Name testSnapshotJson -Scope Global -ErrorAction SilentlyContinue
        Remove-Variable -Name testSnapshotBody -Scope Global -ErrorAction SilentlyContinue
    }
}
