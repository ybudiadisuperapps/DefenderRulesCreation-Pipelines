[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Pester mocks run in a separate module scope; the test state is removed after the suite.')]
param()

BeforeAll {
    $script:approvalScript = Join-Path $PSScriptRoot '..\Invoke-DefenderMetadataApproval.ps1'
    $script:repository = 'example/detections'
}

Describe 'Defender metadata approval' {
    BeforeEach {
        $global:approvalTestState = @{
            metadata = '{"id":"test-rule","metadataApproved":false,"description":"reviewed"}'
            headRepo = $script:repository
            prReads = 0
            changedHead = $false
            failPut = $false
            putBody = $null
        }

        Mock Invoke-RestMethod {
            param($Uri, $Method, $Body)
            if ($Method -eq 'Put') {
                if ($global:approvalTestState.failPut) {
                    throw 'GitHub rejected the update'
                }
                $global:approvalTestState.putBody = $Body | ConvertFrom-Json
                return @{ commit = @{ sha = 'commit-1' } }
            }
            if ($Uri -match '/pulls/') {
                $global:approvalTestState.prReads++
                $sha = if ($global:approvalTestState.changedHead -and $global:approvalTestState.prReads -gt 1) { 'head-2' } else { 'head-1' }
                return @{
                    state = 'open'
                    head = @{ repo = @{ full_name = $global:approvalTestState.headRepo }; ref = 'feature/rule'; sha = $sha }
                }
            }
            return @{
                type = 'file'
                encoding = 'base64'
                sha = 'file-1'
                content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($global:approvalTestState.metadata))
            }
        }
    }

    It 'commits only the approved metadata to the PR branch' {
        & $script:approvalScript -Repository $script:repository -PullRequestNumber 12 `
            -RuleId 'test-rule' -Token 'test-token' -ApiUrl 'https://api.example.test'

        $global:approvalTestState.putBody.branch | Should -Be 'feature/rule'
        $global:approvalTestState.putBody.sha | Should -Be 'file-1'
        $result = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($global:approvalTestState.putBody.content)) |
            ConvertFrom-Json
        $result.metadataApproved | Should -BeTrue
        $result.description | Should -Be 'reviewed'
    }

    It 'does not commit when metadata is already approved' {
        $global:approvalTestState.metadata = '{"id":"test-rule","metadataApproved":true}'
        & $script:approvalScript -Repository $script:repository -PullRequestNumber 12 `
            -RuleId 'test-rule' -Token 'test-token' -ApiUrl 'https://api.example.test'
        $global:approvalTestState.putBody | Should -BeNullOrEmpty
    }

    It 'rejects forks without committing' {
        $global:approvalTestState.headRepo = 'someone/fork'
        {
            & $script:approvalScript -Repository $script:repository -PullRequestNumber 12 `
                -RuleId 'test-rule' -Token 'test-token' -ApiUrl 'https://api.example.test'
        } | Should -Throw '*head branch must belong*'
        $global:approvalTestState.putBody | Should -BeNullOrEmpty
    }

    It 'rejects a changed PR head without committing' {
        $global:approvalTestState.changedHead = $true
        {
            & $script:approvalScript -Repository $script:repository -PullRequestNumber 12 `
                -RuleId 'test-rule' -Token 'test-token' -ApiUrl 'https://api.example.test'
        } | Should -Throw '*changed during approval*'
        $global:approvalTestState.putBody | Should -BeNullOrEmpty
    }

    It 'rejects metadata without a boolean approval field' {
        $global:approvalTestState.metadata = '{"id":"test-rule","metadataApproved":"false"}'
        {
            & $script:approvalScript -Repository $script:repository -PullRequestNumber 12 `
                -RuleId 'test-rule' -Token 'test-token' -ApiUrl 'https://api.example.test'
        } | Should -Throw '*boolean metadataApproved*'
        $global:approvalTestState.putBody | Should -BeNullOrEmpty
    }

    It 'surfaces a rejected GitHub update instead of reporting success' {
        $global:approvalTestState.failPut = $true
        {
            & $script:approvalScript -Repository $script:repository -PullRequestNumber 12 `
                -RuleId 'test-rule' -Token 'test-token' -ApiUrl 'https://api.example.test'
        } | Should -Throw '*GitHub rejected the update*'
        $global:approvalTestState.putBody | Should -BeNullOrEmpty
    }

    It 'rejects an invalid rule ID before requesting GitHub data' {
        {
            & $script:approvalScript -Repository $script:repository -PullRequestNumber 12 `
                -RuleId '../test-rule' -Token 'test-token' -ApiUrl 'https://api.example.test'
        } | Should -Throw '*Invalid rule ID*'
        $global:approvalTestState.prReads | Should -Be 0
    }

    AfterAll {
        Remove-Variable -Name approvalTestState -Scope Global -ErrorAction SilentlyContinue
    }
}

