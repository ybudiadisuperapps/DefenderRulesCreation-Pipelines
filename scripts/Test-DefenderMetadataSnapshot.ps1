function Test-DefenderMetadataSnapshot {
    param(
        [Parameter(Mandatory)] [string] $SnapshotPath,
        [Parameter(Mandatory)] [string] $RuleRoot,
        [string] $RuleId
    )
    . "$PSScriptRoot/DefenderMetadata.ps1"
    $manifest = Get-Content -LiteralPath $SnapshotPath -Raw | ConvertFrom-Json -Depth 50
    if ($manifest.version -ne 1 -or $manifest.prNumber -lt 1 -or
        $manifest.repository -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' -or
        $manifest.envelopeSha256 -notmatch '^[a-f0-9]{64}$' -or
        @($manifest.rules).Count -eq 0 -or
        @($manifest.rules.id | Sort-Object -Unique).Count -ne $manifest.rules.Count) {
        throw 'Invalid metadata snapshot manifest.'
    }
    if ($RuleId -and @($manifest.rules | Where-Object id -CEQ $RuleId).Count -ne 1) {
        throw "Rule '$RuleId' is not included in the reviewed metadata snapshot."
    }
    foreach ($rule in $manifest.rules) {
        if ($rule.id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9-]*$' -or
            $rule.kqlPath -cnotmatch "^rules/$([regex]::Escape($rule.id))/[^/\\]+\.kql$") {
            throw 'Invalid snapshot rule path.'
        }
        $files = @(Get-ChildItem -LiteralPath (Join-Path $RuleRoot $rule.id) -Filter '*.kql' -File)
        if ($files.Count -ne 1 -or "rules/$($rule.id)/$($files[0].Name)" -cne $rule.kqlPath) {
            throw "Snapshot query path does not match rule '$($rule.id)'."
        }
        $query = Get-Content $files[0].FullName -Raw
        $metadata = Get-Content (Join-Path $RuleRoot "$($rule.id)/metadata.json") -Raw | ConvertFrom-Json -Depth 50
        if ((Get-DefenderKqlHash $query) -cne $rule.kqlSha256 -or
            (Get-DefenderHash (ConvertTo-DefenderCanonicalJson $metadata)) -cne $rule.metadataSha256) {
            throw "Snapshot integrity failed for '$($rule.id)'."
        }
        Test-DefenderMetadata -Metadata $metadata -Query $query -RuleId $rule.id
    }
    return $manifest
}
