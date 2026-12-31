[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Repository,
    [Parameter(Mandatory)] [ValidateRange(1, 2147483647)] [int] $PullRequestNumber,
    [string] $Token = $env:GH_TOKEN,
    [string] $CheckToken = $env:GITHUB_TOKEN,
    [string] $ApiUrl = 'https://api.github.com'
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/DefenderMetadata.ps1"
if ($Repository -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') { throw 'Invalid repository.' }
if (-not $Token -or -not $CheckToken) { throw 'App and check-publishing tokens are required.' }
$repoUrl = "$($ApiUrl.TrimEnd('/'))/repos/$Repository"

function Invoke-SnapshotApi {
    param([string] $Path, [string] $Method = 'Get', $Value, [switch] $Check)
    $headers = @{
        Authorization = "Bearer $(if ($Check) { $CheckToken } else { $Token })"
        Accept = 'application/vnd.github+json'
        'X-GitHub-Api-Version' = '2022-11-28'
    }
    $arguments = @{ Uri = "$repoUrl/$Path"; Method = $Method; Headers = $headers; TimeoutSec = 60 }
    if ($null -ne $Value) {
        $arguments.ContentType = 'application/json'
        $arguments.Body = ConvertTo-DefenderCanonicalJson $Value
    }
    Invoke-RestMethod @arguments
}

function Read-SnapshotFile {
    param([string] $Path, $Tree)
    $entry = @($Tree | Where-Object path -CEQ $Path)
    if ($entry.Count -ne 1 -or $entry[0].type -ne 'blob' -or $entry[0].mode -ne '100644') {
        throw "Expected a regular non-executable file at '$Path'."
    }
    $blob = Invoke-SnapshotApi "git/blobs/$($entry[0].sha)"
    if ($blob.encoding -ne 'base64' -or $blob.size -gt 262144) { throw "Unsupported or oversized file '$Path'." }
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($blob.content))
}

function Assert-SnapshotCurrent {
    param([string] $ExpectedHead, [string] $ExpectedEnvelopeHash)
    $latest = Invoke-SnapshotApi "pulls/$PullRequestNumber"
    if ($latest.state -ne 'open' -or $latest.head.repo.full_name -cne $Repository -or
        $latest.head.sha -cne $ExpectedHead -or
        (Get-DefenderHash (ConvertTo-DefenderCanonicalJson (Get-DefenderPrEnvelope $latest.body))) -cne $ExpectedEnvelopeHash) {
        throw 'PR head or structured metadata changed; wait for the latest snapshot run.'
    }
}

$pr = Invoke-SnapshotApi "pulls/$PullRequestNumber"
if ($pr.state -ne 'open') { throw 'Only open pull requests can be snapshotted.' }
$head = $pr.head.sha
$check = Invoke-SnapshotApi 'check-runs' 'Post' @{
    name = 'Validate Defender Metadata Snapshot'; head_sha = $head; status = 'in_progress'
    output = @{ title = 'Validating PR metadata'; summary = 'Metadata must match the latest frozen KQL revision before review.' }
} -Check

try {
    if ($pr.head.repo.full_name -cne $Repository) {
        throw 'Fork snapshots are not supported. Submit from a branch in this repository; no fork code will run with App credentials.'
    }
    if ($pr.base.ref -cne 'main' -or $pr.head.ref -ceq 'main') { throw 'Snapshot PR must target main from a feature branch.' }
    $files = @()
    for ($page = 1; $page -le 30; $page++) {
        $batch = @(Invoke-SnapshotApi "pulls/$PullRequestNumber/files?per_page=100&page=$page")
        $files += $batch
        if ($batch.Count -lt 100) { break }
        if ($page -eq 30) { throw 'PR file listing exceeds the supported limit.' }
    }
    $changedIds = @(
        foreach ($file in $files) {
            if ($file.filename -match '^rules/([^/]+)/') {
                if ($file.status -eq 'removed' -or $file.status -eq 'renamed') { throw 'Rule deletion/rename requires a separate supported migration.' }
                $Matches[1]
            } elseif ($file.filename -match '^rules/[^/]+\.kql$') { throw 'KQL must be placed under rules/<id>/.' }
        }
    ) | Sort-Object -Unique
    $changedIds = @($changedIds)
    if ($changedIds.Count -eq 0) {
        Invoke-SnapshotApi "check-runs/$($check.id)" 'Patch' @{
            status = 'completed'; conclusion = 'success'
            output = @{ title = 'No detection rules changed'; summary = 'This PR does not require a detection metadata snapshot.' }
        } -Check | Out-Null
        return
    }
    $envelope = Get-DefenderPrEnvelope $pr.body
    $envelopeHash = Get-DefenderHash (ConvertTo-DefenderCanonicalJson $envelope)
    if (($changedIds -join "`n") -cne (@($envelope.rules.id | Sort-Object) -join "`n")) {
        throw 'PR metadata must describe every changed rule exactly once, and no unchanged rules.'
    }
    $commit = Invoke-SnapshotApi "git/commits/$head"
    $treeResponse = Invoke-SnapshotApi "git/trees/$($commit.tree.sha)?recursive=1"
    if ($treeResponse.truncated) { throw 'Repository tree is truncated; cannot safely inspect rule files.' }
    $tree = @($treeResponse.tree)
    $entries = @()
    $manifestRules = @()
    $contentMatches = $true
    foreach ($rule in @($envelope.rules | Sort-Object id)) {
        $queryFiles = @($tree | Where-Object { $_.path -cmatch "^rules/$([regex]::Escape($rule.id))/[^/]+\.kql$" })
        if ($queryFiles.Count -ne 1) { throw "Rule '$($rule.id)' must contain exactly one KQL file." }
        $query = Read-SnapshotFile $queryFiles[0].path $tree
        Test-DefenderPrRule -Rule $rule -Query $query
        $metadataJson = ConvertTo-DefenderCanonicalJson $rule.metadata
        $metadataPath = "rules/$($rule.id)/metadata.json"
        $metadataHash = Get-DefenderHash $metadataJson
        $existing = @($tree | Where-Object path -CEQ $metadataPath)
        if ($existing.Count -eq 1) {
            $old = Read-SnapshotFile $metadataPath $tree | ConvertFrom-Json -Depth 50
            if ((Get-DefenderHash (ConvertTo-DefenderCanonicalJson $old)) -cne $metadataHash) { $contentMatches = $false }
        } else { $contentMatches = $false }
        $entries += @{ path = $metadataPath; mode = '100644'; type = 'blob'; content = $metadataJson + "`n" }
        $manifestRules += [ordered]@{
            id = $rule.id; kqlPath = $queryFiles[0].path
            kqlSha256 = $rule.kqlSha256; metadataSha256 = $metadataHash
        }
    }
    $manifest = [ordered]@{
        version = 1; repository = $Repository; prNumber = $PullRequestNumber
        envelopeSha256 = $envelopeHash; rules = $manifestRules
    }
    $manifestJson = ConvertTo-DefenderCanonicalJson $manifest
    $manifestPath = '.defender/metadata-snapshot.json'
    $oldManifest = @($tree | Where-Object path -CEQ $manifestPath)
    $manifestMatches = $false
    if ($oldManifest.Count -eq 1) {
        $previousManifest = Read-SnapshotFile $manifestPath $tree | ConvertFrom-Json -Depth 50
        $manifestMatches = (ConvertTo-DefenderCanonicalJson $previousManifest) -ceq $manifestJson
    }
    Assert-SnapshotCurrent $head $envelopeHash
    if (-not ($contentMatches -and $manifestMatches -and $commit.message -ceq "Freeze Defender metadata for PR #$PullRequestNumber")) {
        $entries += @{ path = $manifestPath; mode = '100644'; type = 'blob'; content = $manifestJson + "`n" }
        $newTree = Invoke-SnapshotApi 'git/trees' 'Post' @{ base_tree = $commit.tree.sha; tree = $entries }
        $newCommit = Invoke-SnapshotApi 'git/commits' 'Post' @{
            message = "Freeze Defender metadata for PR #$PullRequestNumber"
            tree = $newTree.sha; parents = @($head)
        }
        Assert-SnapshotCurrent $head $envelopeHash
        $ref = [uri]::EscapeDataString($pr.head.ref)
        Invoke-SnapshotApi "git/refs/heads/$ref" 'Patch' @{ sha = $newCommit.sha; force = $false } | Out-Null
        $head = $newCommit.sha
        Write-Output "Frozen metadata in commit $head. Independent review of this commit is required."
    } else { Write-Output 'Metadata snapshot already matches; no commit created.' }
    Assert-SnapshotCurrent $head $envelopeHash
    if ($head -cne $pr.head.sha) {
        Invoke-SnapshotApi "check-runs/$($check.id)" 'Patch' @{ status = 'completed'; conclusion = 'neutral' } -Check | Out-Null
        $check = Invoke-SnapshotApi 'check-runs' 'Post' @{
            name = 'Validate Defender Metadata Snapshot'; head_sha = $head; status = 'in_progress'
        } -Check
    }
    Invoke-SnapshotApi "check-runs/$($check.id)" 'Patch' @{
        status = 'completed'; conclusion = 'success'
        output = @{ title = 'Metadata snapshot matches'; summary = 'Review this exact commit. Subsequent metadata or KQL changes require a new snapshot and review.' }
    } -Check | Out-Null
    Assert-SnapshotCurrent $head $envelopeHash
} catch {
    $message = $_.Exception.Message
    Invoke-SnapshotApi "check-runs/$($check.id)" 'Patch' @{
        status = 'completed'; conclusion = 'failure'
        output = @{ title = 'Metadata snapshot rejected'; summary = $message }
    } -Check | Out-Null
    throw $message
}
