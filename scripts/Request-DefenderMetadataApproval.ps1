[CmdletBinding()]
param(
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [Parameter(Mandatory)]
    [string]$Repository,
    [Parameter(Mandatory)]
    [string]$PullRequestNumber,
    [string]$Token = $env:GH_TOKEN
)

$ErrorActionPreference = 'Stop'

if (-not $Token) {
    throw "GH_TOKEN is required to publish metadata approval instructions."
}

$pending = @()
foreach ($directory in Get-ChildItem -Path $RuleRoot -Directory) {
    $metadataPath = Join-Path $directory.FullName 'metadata.json'
    $kqlFiles = @(
        $preferred = Join-Path $directory.FullName 'rule.kql'
        if (Test-Path $preferred) {
            Get-Item $preferred
        } else {
            Get-ChildItem -Path $directory.FullName -Filter '*.kql' -File
        }
    )

    if (-not (Test-Path $metadataPath)) {
        continue
    }

    $metadata = Get-Content $metadataPath -Raw | ConvertFrom-Json
    if ($metadata.metadataApproved -eq $true) {
        continue
    }

    $pending += [pscustomobject]@{
        ruleId = $directory.Name
        metadataPath = "rules/$($directory.Name)/metadata.json"
        kqlPath = if ($kqlFiles.Count -eq 1) { "rules/$($directory.Name)/$($kqlFiles[0].Name)" } else { "rules/$($directory.Name)" }
        metadata = $metadata
    }
}

if ($pending.Count -eq 0) {
    Write-Output "No metadata drafts require approval."
    exit 0
}

$sectionLines = [System.Collections.Generic.List[string]]::new()
foreach ($item in $pending) {
    $metadataJson = $item.metadata | ConvertTo-Json -Depth 10
    $codeFence = '```'
    $workflowUrl = "https://github.com/$Repository/actions/workflows/defender-metadata-approval.yml"
    $approveText = "**[Approve]($workflowUrl)** - This changes ``metadataApproved`` to ``true`` for rule ``$($item.ruleId)``."
    $workflowInstructions = "Open the workflow and enter pull request ``$PullRequestNumber`` and rule ``$($item.ruleId)``."
    $section = "### $($item.ruleId)" +
        "`n`n- KQL: $($item.kqlPath)" +
        "`n- Metadata: $($item.metadataPath)" +
        "`n`n$approveText" +
        "`n`n$workflowInstructions" +
        "`n`n$codeFence" + "json`n" + $metadataJson + "`n" + $codeFence
    $sectionLines.Add($section)
}
$sections = [string]::Join("`n`n---`n`n", $sectionLines)

$body = @"
<!-- defender-metadata-approval -->
## Defender metadata approval required

The generated metadata is only an advisory draft. Review every field below, correct any inaccurate values, and set:

```json
"metadataApproved": true
```

The `Validate Defender Rule` check will remain failing until each pending metadata draft is approved.

$($sections -join "`n---`n")
"@

$headers = @{
    Authorization = "Bearer $Token"
    Accept = "application/vnd.github+json"
}
$commentsUri = "https://api.github.com/repos/$Repository/issues/$PullRequestNumber/comments"
$comments = Invoke-RestMethod -Uri $commentsUri -Headers $headers -Method Get
$existing = @($comments | Where-Object { $_.body -like '*<!-- defender-metadata-approval -->*' } | Select-Object -First 1)

if ($existing.Count -gt 0) {
    Invoke-RestMethod `
        -Uri "https://api.github.com/repos/$Repository/issues/comments/$($existing[0].id)" `
        -Headers $headers `
        -Method Patch `
        -ContentType "application/json" `
        -Body (@{ body = $body } | ConvertTo-Json -Depth 10 -Compress)
    Write-Output "Updated the metadata approval prompt."
} else {
    Invoke-RestMethod `
        -Uri $commentsUri `
        -Headers $headers `
        -Method Post `
        -ContentType "application/json" `
        -Body (@{ body = $body } | ConvertTo-Json -Depth 10 -Compress)
    Write-Output "Published the metadata approval prompt."
}
