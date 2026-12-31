BeforeAll {
    $script:generator = Join-Path $PSScriptRoot '..\New-DefenderRuleMetadata.ps1'
    $script:repoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
}

Describe 'New Defender rule metadata' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $script:ruleDir = Join-Path $script:root 'new-rule'
        New-Item -ItemType Directory -Path $script:ruleDir -Force | Out-Null
        $script:metadataPath = Join-Path $script:ruleDir 'metadata.json'
    }

    It 'creates a specific PowerShell proposal with projected entities' {
        Copy-Item (Join-Path $script:repoRoot 'rules\example-suspicious-powershell\rule.kql') $script:ruleDir
        & $script:generator -RuleRoot $script:root -Write
        $metadata = Get-Content $script:metadataPath -Raw | ConvertFrom-Json
        $metadata.PSObject.Properties.Name | Should -Not -Contain 'metadataApproved'
        $metadata.displayName | Should -Be 'PowerShell Download or Execution Commands'
        $metadata.description | Should -Match 'Invoke-WebRequest'
        $metadata.mitre[0].technique | Should -Be 'T1059.001'
        $metadata.entities.hosts[0].deviceIdColumn | Should -Be 'DeviceId'
        $metadata.entities.accounts[0].nameColumn | Should -Be 'AccountName'
        $metadata.entities.files[0].nameColumn | Should -Be 'FileName'
        $metadata.entities.PSObject.Properties.Name | Should -Not -Contain 'ips'
    }

    It 'does not classify a query with an additional schema-changing operator' {
        $query = Get-Content (Join-Path $script:repoRoot 'rules\example-suspicious-powershell\rule.kql') -Raw
        $query += "`n| summarize count()"
        Set-Content (Join-Path $script:ruleDir 'rule.kql') $query
        { & $script:generator -RuleRoot $script:root -Write } | Should -Throw '*Cannot safely infer*'
        Test-Path $script:metadataPath | Should -BeFalse
    }

    It 'does not classify a sign-in query whose failure codes include success' {
        Copy-Item (Join-Path $script:repoRoot 'rules\password-spray-01\rule.kql') $script:ruleDir
        { & $script:generator -RuleRoot $script:root -Write } | Should -Throw '*Cannot safely infer*'
        Test-Path $script:metadataPath | Should -BeFalse
    }

    It 'requires a proposal for a complex sign-in query even without success codes' {
        $query = Get-Content (Join-Path $script:repoRoot 'rules\password-spray-01\rule.kql') -Raw
        $query = $query.Replace('50053, 50126, 50055, 0', '50053, 50126, 50055')
        Set-Content (Join-Path $script:ruleDir 'rule.kql') $query
        { & $script:generator -RuleRoot $script:root -Write } | Should -Throw '*Cannot safely infer*'
        Test-Path $script:metadataPath | Should -BeFalse
    }

    It 'suggests a password-spray mapping for the narrowly supported sign-in pattern' {
        $query = @'
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == "50126"
| summarize FailedPrincipalCount = dcount(UserPrincipalName) by bin(TimeGenerated, 20m), IPAddress
| where FailedPrincipalCount >= 5
| project IPAddress, FailedPrincipalCount
'@
        Set-Content (Join-Path $script:ruleDir 'rule.kql') $query
        & $script:generator -RuleRoot $script:root -Write
        $metadata = Get-Content $script:metadataPath -Raw | ConvertFrom-Json
        $metadata.mitre[0].technique | Should -Be 'T1110.003'
        $metadata.entities.ips[0].addressColumn | Should -Be 'IPAddress'
        $metadata.PSObject.Properties.Name | Should -Not -Contain 'metadataApproved'
    }

    It 'requires a proposal for an unrecognized query' {
        Set-Content (Join-Path $script:ruleDir 'rule.kql') 'DeviceEvents | take 10'
        { & $script:generator -RuleRoot $script:root -Write } | Should -Throw '*metadata.proposal.json*'
        Test-Path $script:metadataPath | Should -BeFalse
    }

    It 'uses a schema-valid proposal without an approval flag' {
        Set-Content (Join-Path $script:ruleDir 'rule.kql') `
            'DeviceEvents | where ActionType == "AntivirusDetection" | project Timestamp, DeviceId'
        $proposal = Get-Content (Join-Path $script:repoRoot 'rules\example-suspicious-powershell\metadata.json') -Raw |
            ConvertFrom-Json
        $proposal.id = 'new-rule'
        $proposal.displayName = 'Antivirus Detection Events'
        $proposal.description = 'Finds DeviceEvents records with the AntivirusDetection action type.'
        $proposal.mitre = @()
        $proposal.entities = '{"hosts":[{"deviceIdColumn":"DeviceId"}]}' | ConvertFrom-Json
        $proposal | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $script:ruleDir 'metadata.proposal.json')
        & $script:generator -RuleRoot $script:root -Write
        $metadata = Get-Content $script:metadataPath -Raw | ConvertFrom-Json
        $metadata.PSObject.Properties.Name | Should -Not -Contain 'metadataApproved'
        $metadata.displayName | Should -Be $proposal.displayName
    }

    It 'rejects a proposal with an unsupported ATT&CK tactic' {
        Set-Content (Join-Path $script:ruleDir 'rule.kql') 'DeviceEvents | take 10'
        $proposal = Get-Content (Join-Path $script:repoRoot 'rules\example-suspicious-powershell\metadata.json') -Raw |
            ConvertFrom-Json
        $proposal.id = 'new-rule'
        $proposal.mitre[0].tactic = 'Made Up'
        $proposal | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $script:ruleDir 'metadata.proposal.json')
        { & $script:generator -RuleRoot $script:root -Write } | Should -Throw '*unknown ATT&CK tactic*'
        Test-Path $script:metadataPath | Should -BeFalse
    }

    It 'rejects a proposal with a display name longer than eight words' {
        Set-Content (Join-Path $script:ruleDir 'rule.kql') 'DeviceEvents | take 10'
        $proposal = Get-Content (Join-Path $script:repoRoot 'rules\example-suspicious-powershell\metadata.json') -Raw |
            ConvertFrom-Json
        $proposal.id = 'new-rule'
        $proposal.displayName = 'One Two Three Four Five Six Seven Eight Nine'
        $proposal | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $script:ruleDir 'metadata.proposal.json')
        { & $script:generator -RuleRoot $script:root -Write } | Should -Throw
        Test-Path $script:metadataPath | Should -BeFalse
    }

    It 'does not overwrite an existing metadata file' {
        Set-Content (Join-Path $script:ruleDir 'rule.kql') 'DeviceEvents | take 10'
        Set-Content $script:metadataPath '{"existing":true}'
        & $script:generator -RuleRoot $script:root -Write
        (Get-Content $script:metadataPath -Raw | ConvertFrom-Json).existing | Should -BeTrue
    }
}
