[CmdletBinding()]
param(
    [string] $RuleRoot = "$PSScriptRoot/../rules",
    [string[]] $RuleId,
    [string] $ProposalPath,
    [string] $OutputPath = 'defender-pr-body.md',
    [switch] $AnalyseOnly,
    [switch] $Create,
    [string] $Repository,
    [string] $Base = 'main',
    [string] $Title = 'Add Defender detection rules'
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/DefenderMetadata.ps1"

function Read-RuleQuery {
    param([string] $Id)
    if ($Id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9-]*$') { throw "Invalid rule ID '$Id'." }
    $files = @(Get-ChildItem -LiteralPath (Join-Path $RuleRoot $Id) -Filter '*.kql' -File)
    if ($files.Count -ne 1) { throw "Rule '$Id' must contain exactly one KQL file." }
    Get-Content $files[0].FullName -Raw
}

if ($AnalyseOnly) {
    if (-not $RuleId) { throw 'Specify RuleId for local analysis.' }
    foreach ($id in $RuleId) {
        $query = Read-RuleQuery $id
        [ordered]@{ id = $id; analysis = Get-DefenderKqlAnalysis $query } | ConvertTo-Json -Depth 20
    }
    return
}
if (-not $ProposalPath) { throw 'Provide ProposalPath containing the Copilot-assisted JSON envelope.' }
$proposalJson = Get-Content -LiteralPath $ProposalPath -Raw
$body = "<!-- defender-metadata:v1 -->`n" + '```json' + "`n$proposalJson`n" + '```' + "`n<!-- /defender-metadata -->"
$envelope = Get-DefenderPrEnvelope $body
foreach ($rule in $envelope.rules) {
    Test-DefenderPrRule -Rule $rule -Query (Read-RuleQuery $rule.id)
}
$body = @"
## Detection metadata proposal

Review the KQL evidence, threat mappings, entity columns, and operational recommendations below.
The trusted workflow freezes this proposal in a commit. Independent review of that latest
commit is required; AI recommendations are not approval.

$body

## Reviewer notes

Scope recommendations are advisory. No automated response actions are requested.
Unknown output types require live Advanced Hunting schema validation before deployment.
"@
if ([IO.Path]::GetFullPath($OutputPath) -eq [IO.Path]::GetFullPath($ProposalPath)) { throw 'OutputPath must not overwrite the proposal.' }
Set-Content -LiteralPath $OutputPath -Value $body -Encoding utf8
Write-Output "Validated PR description written to $OutputPath. No commits or pushes were made."
if ($Create) {
    if (-not $Repository) { throw 'Repository is required with Create.' }
    gh pr create --repo $Repository --base $Base --title $Title --body-file $OutputPath
    if ($LASTEXITCODE -ne 0) { throw 'GitHub CLI could not create the pull request.' }
}
