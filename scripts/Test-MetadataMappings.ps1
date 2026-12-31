[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Import-Module Pester -MinimumVersion 5.0 -ErrorAction Stop
$result = Invoke-Pester -Path "$PSScriptRoot/tests/DefenderMetadataWorkflow.Tests.ps1",
    "$PSScriptRoot/tests/DefenderNewRuleDeployment.Tests.ps1" -PassThru
if ($result.FailedCount -gt 0) { throw "$($result.FailedCount) metadata mapping tests failed." }
Write-Output 'Metadata mapping tests passed.'
