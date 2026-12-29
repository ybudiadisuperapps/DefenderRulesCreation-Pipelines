[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Repository,
    [Parameter(Mandatory)]
    [string]$PullRequestNumber,
    [Parameter(Mandatory)]
    [string]$RuleId,
    [string]$Token = $env:GH_TOKEN,
    [string]$ApiUrl = $env:GITHUB_API_URL
)

$ErrorActionPreference = 'Stop'

if ($Repository -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw 'Invalid repository name.'
}
if ($PullRequestNumber -notmatch '^[1-9][0-9]*$') {
    throw 'Pull request number must be a positive integer.'
}
if ($RuleId -notmatch '^[a-z0-9][a-z0-9-]*$') {
    throw 'Invalid rule ID.'
}
if (-not $Token) {
    throw 'A GitHub App installation token is required.'
}
if (-not $ApiUrl) {
    $ApiUrl = 'https://api.github.com'
}

$headers = @{
    Authorization = "Bearer $Token"
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
}
$repoUrl = "$($ApiUrl.TrimEnd('/'))/repos/$Repository"
$pullRequest = Invoke-RestMethod -Uri "$repoUrl/pulls/$PullRequestNumber" -Headers $headers
if ($pullRequest.state -ne 'open' -or $pullRequest.head.repo.full_name -ne $Repository) {
    throw 'The pull request must be open and its head branch must belong to this repository.'
}

$branch = [string]$pullRequest.head.ref
if (-not $branch) {
    throw 'The pull request has no head branch.'
}
$path = "rules/$RuleId/metadata.json"
$fileUrl = "$repoUrl/contents/$path"
$ref = [uri]::EscapeDataString($branch)
$file = Invoke-RestMethod -Uri "${fileUrl}?ref=$ref" -Headers $headers
if ($file.type -ne 'file' -or $file.encoding -ne 'base64' -or -not $file.sha -or -not $file.content) {
    throw "Unable to read a regular metadata file at '$path'."
}

$content = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($file.content))
$metadata = $content | ConvertFrom-Json -ErrorAction Stop
if ($metadata.id -cne $RuleId -or $metadata.metadataApproved -isnot [bool]) {
    throw 'Metadata must contain a matching ID and a boolean metadataApproved field.'
}
if ($metadata.metadataApproved) {
    Write-Output "Metadata is already approved for '$RuleId'."
    return
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("defender-approval-" + [guid]::NewGuid())
$ruleDirectory = Join-Path $tempRoot $RuleId
try {
    New-Item -ItemType Directory -Path $ruleDirectory -ErrorAction Stop | Out-Null
    $tempMetadataPath = Join-Path $ruleDirectory 'metadata.json'
    [System.IO.File]::WriteAllText($tempMetadataPath, $content, [System.Text.UTF8Encoding]::new($false))
    & "$PSScriptRoot/Set-DefenderMetadataApproval.ps1" -RuleId $RuleId -RuleRoot $tempRoot

    $currentPr = Invoke-RestMethod -Uri "$repoUrl/pulls/$PullRequestNumber" -Headers $headers
    if ($currentPr.state -ne 'open' -or $currentPr.head.repo.full_name -ne $Repository -or
        $currentPr.head.ref -cne $branch -or $currentPr.head.sha -cne $pullRequest.head.sha) {
        throw 'The pull request changed during approval. Review the current metadata and retry.'
    }

    $updatedBytes = [System.IO.File]::ReadAllBytes($tempMetadataPath)
    $body = @{
        message = "Approve metadata for $RuleId"
        content = [Convert]::ToBase64String($updatedBytes)
        sha = $file.sha
        branch = $branch
    } | ConvertTo-Json -Compress
    $result = Invoke-RestMethod -Method Put -Uri $fileUrl -Headers $headers -ContentType 'application/json' -Body $body
    if (-not $result.commit.sha) {
        throw 'GitHub did not return a commit SHA for the approval.'
    }
    Write-Output "Committed metadata approval for '$RuleId' on '$branch': $($result.commit.sha)"
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force
    }
}
