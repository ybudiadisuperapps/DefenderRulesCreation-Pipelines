[CmdletBinding()]
param(
    [string] $SnapshotPath = "$PSScriptRoot/../.defender/metadata-snapshot.json",
    [string] $RuleRoot = "$PSScriptRoot/../rules",
    [Parameter(Mandatory)] [string] $Repository,
    [Parameter(Mandatory)] [string] $CommitSha,
    [string] $Token = $env:GH_TOKEN,
    [string] $ApiUrl = 'https://api.github.com'
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Test-DefenderMetadataSnapshot.ps1"
. "$PSScriptRoot/DefenderMetadata.ps1"
$manifest = Test-DefenderMetadataSnapshot -SnapshotPath $SnapshotPath -RuleRoot $RuleRoot
if ($manifest.repository -cne $Repository -or -not $Token) { throw 'Deployment repository or GitHub credentials do not match the snapshot.' }
$headers = @{ Authorization = "Bearer $Token"; Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28' }
$url = "$($ApiUrl.TrimEnd('/'))/repos/$Repository"
$pr = Invoke-RestMethod "$url/pulls/$($manifest.prNumber)" -Headers $headers -TimeoutSec 60
if (-not $pr.merged -or $pr.base.ref -cne 'main' -or $pr.head.repo.full_name -cne $Repository -or
    $pr.merge_commit_sha -cne $CommitSha) {
    throw 'Deployment must use the merge commit of the snapshotted same-repository PR.'
}
$currentEnvelope = Get-DefenderPrEnvelope $pr.body
if ((Get-DefenderHash (ConvertTo-DefenderCanonicalJson $currentEnvelope)) -cne $manifest.envelopeSha256) {
    throw 'PR metadata changed after the reviewed snapshot; deployment is blocked, not regenerated.'
}
$snapshotCommit = Invoke-RestMethod "$url/commits/$($pr.head.sha)" -Headers $headers -TimeoutSec 60
if ($snapshotCommit.commit.message -notlike "Freeze Defender metadata for PR #$($manifest.prNumber)*") {
    throw 'The latest PR revision is not a metadata snapshot commit; regenerate the snapshot before review.'
}
$reviews = @()
for ($page = 1; $page -le 30; $page++) {
    $batch = @(Invoke-RestMethod "$url/pulls/$($manifest.prNumber)/reviews?per_page=100&page=$page" -Headers $headers -TimeoutSec 60)
    $reviews += $batch
    if ($batch.Count -lt 100) { break }
    if ($page -eq 30) { throw 'Review listing exceeds the supported limit.' }
}
$latestReviews = @($reviews | Where-Object state -ne 'COMMENTED' | Group-Object { $_.user.login } |
    ForEach-Object { $_.Group | Sort-Object submitted_at | Select-Object -Last 1 })
$approved = @($latestReviews | Where-Object {
    $_.state -eq 'APPROVED' -and $_.commit_id -ceq $pr.head.sha -and
    $_.user.login -cne $pr.user.login -and $_.user.type -ne 'Bot'
})
if ($approved.Count -eq 0) { throw 'Independent human approval of the exact snapshot commit is required.' }
if (@($latestReviews | Where-Object state -eq 'CHANGES_REQUESTED').Count -gt 0) {
    throw 'Outstanding change requests must be resolved before deployment.'
}
$checks = Invoke-RestMethod "$url/commits/$($pr.head.sha)/check-runs?check_name=Validate%20Defender%20Metadata%20Snapshot&filter=latest" -Headers $headers -TimeoutSec 60
if (@($checks.check_runs | Where-Object {
    $_.name -ceq 'Validate Defender Metadata Snapshot' -and $_.app.slug -eq 'github-actions' -and $_.conclusion -eq 'success'
}).Count -eq 0) { throw 'The trusted metadata snapshot check did not pass on the reviewed revision.' }

# GitHub file APIs validate that the reviewed head contains this exact immutable manifest.
$file = Invoke-RestMethod "$url/contents/.defender/metadata-snapshot.json?ref=$($pr.head.sha)" -Headers $headers -TimeoutSec 60
if ($file.encoding -ne 'base64' -or $file.type -ne 'file') { throw 'Reviewed snapshot manifest cannot be read.' }
$reviewed = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($file.content)) | ConvertFrom-Json -Depth 50
if ((ConvertTo-DefenderCanonicalJson $reviewed) -cne (ConvertTo-DefenderCanonicalJson $manifest)) {
    throw 'Deployment snapshot differs from the independently reviewed snapshot.'
}
Write-Output "Verified independent review and snapshot provenance for PR #$($manifest.prNumber)."
