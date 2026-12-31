function Get-DefenderHash {
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}

function Get-DefenderKqlHash {
    param([Parameter(Mandatory)] [string] $Query)
    Get-DefenderHash ($Query.Replace("`r`n", "`n"))
}

function ConvertTo-DefenderCanonicalNode {
    param([AllowNull()] $Value)
    if ($Value -is [System.Collections.IDictionary]) {
        $node = [ordered]@{}
        foreach ($key in @($Value.Keys | Sort-Object -CaseSensitive)) {
            $node[$key] = ConvertTo-DefenderCanonicalNode $Value[$key]
        }
        return $node
    }
    if ($Value -is [pscustomobject]) {
        $node = [ordered]@{}
        foreach ($property in @($Value.PSObject.Properties | Sort-Object Name -CaseSensitive)) {
            $node[$property.Name] = ConvertTo-DefenderCanonicalNode $property.Value
        }
        return $node
    }
    if ($Value -is [array]) {
        $items = @(
            foreach ($item in $Value) { ConvertTo-DefenderCanonicalNode $item }
        )
        return ,$items
    }
    return $Value
}

function ConvertTo-DefenderCanonicalJson {
    param([Parameter(Mandatory)] $Value)
    ConvertTo-Json -InputObject (ConvertTo-DefenderCanonicalNode $Value) -Depth 50 -Compress
}

function Get-DefenderKqlAnalysis {
    param([Parameter(Mandatory)] [string] $Query)
    # Mask literals and comments before inspecting operators; never execute KQL.
    $masked = [regex]::Replace($Query, '(?s)/\*.*?\*/|//[^\r\n]*|@"(?:""|[^"])*"|"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''', ' ')
    $operators = @([regex]::Matches($masked, '\|\s*([\w-]+)') | ForEach-Object { $_.Groups[1].Value })
    $columns = @()
    $projection = [regex]::Match($masked, '(?is)\|\s*project\s+([^|;]+)(?:\|\s*(?:take|limit)\s+\d+\s*)?$')
    if ($projection.Success) {
        $parts = @($projection.Groups[1].Value.Trim() -split ',')
        foreach ($part in $parts) {
            if ($part.Trim() -match '^([A-Za-z_]\w*)\s*(?:=\s*[A-Za-z_]\w*)?$') { $columns += $Matches[1] } else { $columns = @(); break }
        }
        $warnings = @()
        if ($columns.Count -eq 0) { $warnings += 'Final output columns cannot be established statically; validate the live result schema.' }
        if ($masked -match '\btable\s*\(') { $warnings += 'Dynamic table references require live data-source validation.' }
    }
    [ordered]@{
        kqlSha256 = Get-DefenderKqlHash $Query
        tables = @([regex]::Matches($masked, '(?m)(?:^|[;(])\s*([A-Z][A-Za-z0-9]+)\s*(?=\||\r?$)') |
            ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        operators = $operators
        filters = @([regex]::Matches($masked, '(?im)\|\s*where\s+([^|\r\n]+)') | ForEach-Object { $_.Groups[1].Value.Trim() })
        outputColumns = $columns
        outputKnown = $columns.Count -gt 0
        requiresLiveSchema = $true
        prohibitedOperator = $masked -match '(?im)(?:^|\|)\s*\.?(create|alter|drop|delete|ingest|externaldata)\b'
        hasJoins = $operators -contains 'join'
        hasAggregations = $operators -contains 'summarize'
        warnings = $warnings
    }
}

function Test-DefenderMetadata {
    param([Parameter(Mandatory)] $Metadata, [string] $Query, [string] $RuleId)
    $json = ConvertTo-DefenderCanonicalJson $Metadata
    if (-not (Test-Json -Json $json -SchemaFile "$PSScriptRoot/../schemas/rule.metadata.schema.json" -ErrorAction Stop)) {
        throw "Metadata for '$RuleId' does not conform to the schema."
    }
    $Metadata = $json | ConvertFrom-Json -Depth 50
    if ($RuleId -and $Metadata.id -cne $RuleId) { throw "Metadata ID must match '$RuleId'." }
    if ($Metadata.description -match '(?i)generated draft|detects activity identified by the .* query') {
        throw "Metadata for '$RuleId' contains a placeholder description."
    }
    $catalog = Get-Content "$PSScriptRoot/../config/attack-techniques.json" -Raw | ConvertFrom-Json -AsHashtable
    foreach ($mapping in $Metadata.mitre) {
        if (-not $catalog.techniques.ContainsKey($mapping.technique) -or
            $catalog.techniques[$mapping.technique] -cnotcontains $mapping.tactic) {
            throw "Unsupported ATT&CK tactic/technique relationship: $($mapping.tactic)/$($mapping.technique)."
        }
    }
    if ($Query) {
        $analysis = Get-DefenderKqlAnalysis $Query
        if ($analysis.prohibitedOperator) { throw "Rule '$RuleId' contains a prohibited KQL operator." }
        foreach ($warning in $analysis.warnings) { Write-Warning "Rule '$RuleId': $warning" }
        if ($analysis.outputKnown) {
            foreach ($entity in $Metadata.entities.PSObject.Properties) {
                foreach ($mapping in $entity.Value) {
                    foreach ($field in $mapping.PSObject.Properties) {
                        if ($analysis.outputColumns -cnotcontains $field.Value) {
                            throw "Rule '$RuleId' maps a column not returned by its final projection: '$($field.Value)'."
                        }
                    }
                }
            }
        }
    }
}

function Get-DefenderPrEnvelope {
    param([Parameter(Mandatory)] [string] $Body)
    if ($Body.Length -gt 60000) { throw 'PR description exceeds 60000 characters.' }
    $blocks = [regex]::Matches($Body, '(?s)<!-- defender-metadata:v1 -->\s*```json\s*(.*?)\s*```\s*<!-- /defender-metadata -->')
    if ($blocks.Count -ne 1 -or @([regex]::Matches($Body, '<!-- defender-metadata:v1 -->')).Count -ne 1) {
        throw 'PR description must contain exactly one defender-metadata:v1 JSON block.'
    }
    $json = $blocks[0].Groups[1].Value
    # Reject duplicate JSON keys instead of accepting a last-value-wins payload.
    $document = [System.Text.Json.JsonDocument]::Parse($json)
    try { Test-DefenderJsonKeys $document.RootElement } finally { $document.Dispose() }
    if (-not (Test-Json -Json $json -SchemaFile "$PSScriptRoot/../schemas/pr.metadata.schema.json" -ErrorAction Stop)) {
        throw 'PR metadata envelope does not conform to its schema.'
    }
    $envelope = $json | ConvertFrom-Json -Depth 50
    if (@($envelope.rules.id | Sort-Object -Unique).Count -ne $envelope.rules.Count) { throw 'Duplicate rule IDs in PR metadata.' }
    return $envelope
}

function Test-DefenderJsonKeys {
    param([System.Text.Json.JsonElement] $Element)
    if ($Element.ValueKind -eq 'Object') {
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($property in $Element.EnumerateObject()) {
            if (-not $names.Add($property.Name)) { throw "Duplicate JSON key '$($property.Name)'." }
            Test-DefenderJsonKeys $property.Value
        }
    } elseif ($Element.ValueKind -eq 'Array') {
        foreach ($item in $Element.EnumerateArray()) { Test-DefenderJsonKeys $item }
    }
}

function Test-DefenderPrRule {
    param([Parameter(Mandatory)] $Rule, [Parameter(Mandatory)] [string] $Query)
    if ((Get-DefenderKqlHash $Query) -cne $Rule.kqlSha256) { throw "KQL changed for '$($Rule.id)'; regenerate the PR metadata." }
    Test-DefenderMetadata -Metadata $Rule.metadata -Query $Query -RuleId $Rule.id
    foreach ($evidence in $Rule.evidence) {
        if (-not $Query.Contains($evidence.quote, [StringComparison]::Ordinal)) {
            throw "Evidence for '$($Rule.id)' is not present in its KQL."
        }
    }
    foreach ($mapping in $Rule.metadata.mitre) {
        if (@($Rule.evidence | Where-Object field -CEQ "mitre/$($mapping.technique)").Count -eq 0) {
            throw "Missing KQL evidence for technique '$($mapping.technique)'."
        }
    }
    if (@($Rule.findings | Where-Object severity -eq 'error').Count -gt 0) {
        throw "Rule '$($Rule.id)' has unresolved error findings."
    }
}
