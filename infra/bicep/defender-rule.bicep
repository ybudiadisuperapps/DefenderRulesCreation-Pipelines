@description('Name of the deployment metadata container')
param deploymentName string = 'defender-detection-rule'

@description('Defender rule identifier')
param ruleId string

@description('Environment name')
@allowed([
  'staging'
  'production'
])
param environmentName string = 'production'

@description('Rule metadata serialized as JSON')
param ruleMetadataJson string

@description('Rule KQL serialized as JSON string')
param ruleQueryJson string

// Defender custom detection rules may not be exposed as ARM resources in all tenants.
// This template validates and carries an immutable deployment payload.
// The PowerShell deployment adapter remains the authoritative API deployment boundary.
output deploymentMetadata object = {
  name: deploymentName
  ruleId: ruleId
  environmentName: environmentName
  ruleMetadataJson: ruleMetadataJson
  ruleQueryJson: ruleQueryJson
}
