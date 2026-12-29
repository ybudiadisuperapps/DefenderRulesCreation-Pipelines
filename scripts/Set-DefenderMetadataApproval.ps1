[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$RuleId,
    [string]$RuleRoot = "$PSScriptRoot/../rules",
    [switch]$Unapprove
)

$ErrorActionPreference = 'Stop'

if ($RuleId -notmatch '^[a-z0-9][a-z0-9-]*$') {
    throw "RuleId '$RuleId' is not valid."
}

$ruleDirectory = Join-Path $RuleRoot $RuleId
$metadataPath = Join-Path $ruleDirectory 'metadata.json'

if (-not (Test-Path $ruleDirectory -PathType Container)) {
    throw "Rule directory '$RuleId' was not found under '$RuleRoot'."
}
if (-not (Test-Path $metadataPath -PathType Leaf)) {
    throw "Metadata file '$metadataPath' was not found."
}

try {
    $metadata = Get-Content -Path $metadataPath -Raw | ConvertFrom-Json -ErrorAction Stop
} catch {
    throw "Metadata file '$metadataPath' contains invalid JSON: $($_.Exception.Message)"
}

if ($metadata.metadataApproved -isnot [bool]) {
    throw "Metadata file '$metadataPath' must contain a boolean metadataApproved field."
}

$approvedValue = -not $Unapprove
if ($metadata.metadataApproved -eq $approvedValue) {
    $state = if ($approvedValue) { 'true' } else { 'false' }
    Write-Output "Metadata approval is already $state for '$RuleId'."
    exit 0
}

if (-not $PSCmdlet.ShouldProcess($metadataPath, "Set metadataApproved to $approvedValue")) {
    Write-Output "DRY-RUN: metadataApproved would change to $approvedValue in '$metadataPath'."
    exit 0
}

$metadata.metadataApproved = $approvedValue
$metadata | ConvertTo-Json -Depth 20 | Set-Content -Path $metadataPath -Encoding utf8

if (-not (Test-Path $metadataPath -PathType Leaf)) {
    throw "Approval update failed because '$metadataPath' could not be written."
}

$saved = Get-Content -Path $metadataPath -Raw | ConvertFrom-Json -ErrorAction Stop
if ($saved.metadataApproved -ne $approvedValue) {
    throw "Approval update failed: metadataApproved was not saved as $approvedValue."
}

$state = if ($approvedValue) { 'true' } else { 'false' }
Write-Output "Success: metadataApproved changed to $state in '$metadataPath'."
