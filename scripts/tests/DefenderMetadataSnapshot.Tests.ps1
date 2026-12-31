BeforeAll {
    . "$PSScriptRoot/../DefenderMetadata.ps1"
    $script:repoRoot = (Resolve-Path "$PSScriptRoot/../..").Path
    $script:snapshotScript = "$PSScriptRoot/../Invoke-DefenderMetadataSnapshot.ps1"
}

Describe 'Trusted PR metadata snapshots' {
    BeforeEach {
        $query = Get-Content "$script:repoRoot/rules/example-suspicious-powershell/rule.kql" -Raw
        $m = Get-Content "$script:repoRoot/rules/example-suspicious-powershell/metadata.json" -Raw | ConvertFrom-Json
        $m.id = 'test-rule'
        $envelope = @{
            version = 1; rules = @(@{
                id = 'test-rule'; kqlSha256 = Get-DefenderKqlHash $query; metadata = $m
                evidence = @(@{ field = 'mitre/T1059.001'; quote = 'powershell.exe'; reason = 'Selects PowerShell process activity.' })
                findings = @()
            })
        }
        $body = "<!-- defender-metadata:v1 -->`n" + '```json' + "`n" +
            (ConvertTo-DefenderCanonicalJson $envelope) + "`n" + '```' + "`n<!-- /defender-metadata -->"
        $global:snapshotState = @{
            body = $body; head = 'head-1'; repo = 'example/detections'; query = $query
            prReads = 0; changeHead = $false; changeBody = $false; commits = 0
            writes = @(); conclusions = @(); tree = @(@{ path = 'rules/test-rule/rule.kql'; type = 'blob'; mode = '100644'; sha = 'query' })
            blobs = @{ query = $query }; extraRule = $false; rejectRef = $false; noRules = $false
        }
        Mock Invoke-RestMethod {
            param($Uri, $Method, $Body)
            $state = $global:snapshotState
            $value = if ($Body) { $Body | ConvertFrom-Json -Depth 50 } else { $null }
            if ($Uri -match '/check-runs') {
                if ($value.conclusion) { $state.conclusions += $value.conclusion }
                return @{ id = 1 }
            }
            if ($Uri -match '/pulls/1/files') {
                if ($state.noRules) { return @(@{ filename = 'README.md'; status = 'modified' }) }
                $files = @(@{ filename = 'rules/test-rule/rule.kql'; status = 'added' })
                if ($state.extraRule) { $files += @{ filename = 'rules/other/rule.kql'; status = 'added' } }
                return $files
            }
            if ($Uri -match '/pulls/1$') {
                $state.prReads++
                if ($state.changeHead -and $state.prReads -gt 1) { $state.head = 'head-new' }
                if ($state.changeBody -and $state.prReads -gt 1) { $state.body = $state.body.Replace('PowerShell Download Command', 'PowerShell Changed Command') }
                return @{
                    state = 'open'; body = $state.body; base = @{ ref = 'main' }
                    head = @{ sha = $state.head; ref = 'feature/rule'; repo = @{ full_name = $state.repo } }
                }
            }
            if ($Uri -match '/git/commits/' -and $Method -eq 'Get') {
                return @{ tree = @{ sha = 'tree' }; message = $(if ($state.head -eq 'snapshot-head') { 'Freeze Defender metadata for PR #1' } else { 'Update KQL' }) }
            }
            if ($Uri -match '/git/trees/' -and $Method -eq 'Get') { return @{ truncated = $false; tree = $state.tree } }
            if ($Uri -match '/git/blobs/(.+)$') {
                $text = $state.blobs[$Matches[1]]
                return @{ encoding = 'base64'; size = $text.Length; content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)) }
            }
            if ($Uri -match '/git/trees$' -and $Method -eq 'Post') {
                $state.writes = @($value.tree)
                return @{ sha = 'new-tree' }
            }
            if ($Uri -match '/git/commits$' -and $Method -eq 'Post') {
                $state.commits++
                return @{ sha = 'snapshot-head' }
            }
            if ($Uri -match '/git/refs/heads/' -and $Method -eq 'Patch') {
                if ($state.rejectRef) { throw 'Non-fast-forward ref update' }
                $value.force | Should -BeFalse
                $state.head = $value.sha
                foreach ($entry in $state.writes) {
                    $state.blobs[$entry.path] = $entry.content
                    $state.tree = @($state.tree | Where-Object path -CNE $entry.path) +
                        @(@{ path = $entry.path; type = 'blob'; mode = '100644'; sha = $entry.path })
                }
                return @{ ref = 'feature/rule' }
            }
            throw "Unexpected API request: $Method $Uri"
        }
    }
    It 'atomically freezes only validated metadata and provenance, then does not loop' {
        & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test'
        $global:snapshotState.commits | Should -Be 1
        $global:snapshotState.writes.path | Should -Contain 'rules/test-rule/metadata.json'
        $global:snapshotState.writes.path | Should -Contain '.defender/metadata-snapshot.json'
        $global:snapshotState.writes.Count | Should -Be 2
        & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test'
        $global:snapshotState.commits | Should -Be 1
        $global:snapshotState.conclusions[-1] | Should -Be 'success'
    }
    It 'passes non-rule PRs without requiring a metadata envelope' {
        $global:snapshotState.noRules = $true
        $global:snapshotState.body = 'Documentation changes.'
        & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test'
        $global:snapshotState.commits | Should -Be 0
        $global:snapshotState.conclusions[-1] | Should -Be 'success'
    }
    It 'ignores narrative edits but freezes structured metadata edits in a new commit' {
        & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test'
        $global:snapshotState.body += "`nReviewer notes changed."
        & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test'
        $global:snapshotState.commits | Should -Be 1
        $global:snapshotState.body = $global:snapshotState.body.Replace('Suspicious PowerShell Download Command', 'Suspicious PowerShell Commands')
        & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test'
        $global:snapshotState.commits | Should -Be 2
    }
    It 'rejects changed heads before a snapshot commit is written' {
        $global:snapshotState.changeHead = $true
        { & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test' } |
            Should -Throw '*changed*'
        $global:snapshotState.commits | Should -Be 0
        $global:snapshotState.conclusions[-1] | Should -Be 'failure'
    }
    It 'rejects changed structured bodies before a snapshot commit is written' {
        $global:snapshotState.changeBody = $true
        { & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test' } |
            Should -Throw '*changed*'
        $global:snapshotState.commits | Should -Be 0
    }
    It 'rejects fork PRs and missing changed-rule entries without writes' {
        $global:snapshotState.repo = 'someone/fork'
        { & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test' } |
            Should -Throw '*Fork*'
        $global:snapshotState.repo = 'example/detections'
        $global:snapshotState.extraRule = $true
        { & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test' } |
            Should -Throw '*every changed rule*'
        $global:snapshotState.commits | Should -Be 0
    }
    It 'surfaces a rejected optimistic ref update without reporting success' {
        $global:snapshotState.rejectRef = $true
        { & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test' } |
            Should -Throw '*Non-fast-forward*'
        $global:snapshotState.head | Should -Be 'head-1'
        $global:snapshotState.conclusions[-1] | Should -Be 'failure'
    }
    It 'rejects a symlink query rather than following a head-controlled path' {
        $global:snapshotState.tree[0].mode = '120000'
        { & $script:snapshotScript -Repository 'example/detections' -PullRequestNumber 1 -Token test -CheckToken test -ApiUrl 'https://api.test' } |
            Should -Throw '*regular*'
        $global:snapshotState.commits | Should -Be 0
    }
    AfterAll { Remove-Variable snapshotState -Scope Global -ErrorAction SilentlyContinue }
}
