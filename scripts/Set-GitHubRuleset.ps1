[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Repository,
    [string]$RulesetPath = "$PSScriptRoot/../.github/rulesets/main.json"
)

$ErrorActionPreference = 'Stop'
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'GitHub CLI gh is required' }

$ruleset = Get-Content $RulesetPath -Raw | ConvertFrom-Json
$existing = gh api "repos/$Repository/rulesets" --paginate | ConvertFrom-Json
$match = @($existing | Where-Object { $_.name -eq $ruleset.name })

if ($match.Count -gt 0) {
    $result = $ruleset | ConvertTo-Json -Depth 20 -Compress |
        gh api --method PUT "repos/$Repository/rulesets/$($match[0].id)" --input -
} else {
    $result = $ruleset | ConvertTo-Json -Depth 20 -Compress |
        gh api --method POST "repos/$Repository/rulesets" --input -
}

Write-Output "Ruleset configured:"
Write-Output $result
