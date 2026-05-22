// ============================================================================
// Sentinel Threat Detection — Main Orchestration Template
// Deploys a Microsoft Sentinel SIEM demo with dual signal sources:
// a deliberately vulnerable Windows VM generating SecurityEvents, and a
// .NET 10 Finance webapp generating application security telemetry via
// Application Insights — both converging on a shared Log Analytics Workspace.
// ============================================================================

targetScope = 'resourceGroup'

// ============================================================================
// Parameters
// ============================================================================

@description('Azure region for all resources')
param location string = 'eastus2'

@description('Environment name used in resource naming (e.g., demo, dev)')
@minLength(1)
@maxLength(10)
param environment string

@description('Project name for tagging')
param projectName string = 'sentinel-threat-detection'

@description('Owner tag value')
param owner string = 'demo-deployer'

@description('Principal ID of the deploying user. Azure Developer CLI populates this automatically.')
param principalId string

@secure()
@description('VM admin password. Set via: azd env set VM_ADMIN_PASSWORD <value>')
param vmAdminPassword string

@description('VM admin username')
param vmAdminUsername string = 'azureadmin'

// ============================================================================
// Variables
// ============================================================================

var uniqueSuffix = uniqueString(resourceGroup().id)

var tags = {
  Environment: environment
  ManagedBy: 'Bicep'
  Project: projectName
  SecurityControl: 'Ignore'
  Owner: owner
}

// Resource naming — CAF conventions
var logAnalyticsName = 'log-sentinel-threat-det-${environment}'
var kvName = 'kv-${take('senthreat', 8)}-${take(environment, 3)}-${take(uniqueSuffix, 6)}'
var vnetName = 'vnet-sentinel-threat-det-${environment}'
var subnetName = 'snet-workload-${environment}'
var nsgName = 'nsg-workload-${environment}'
var pipName = 'pip-vm-vuln-${environment}'
var nicName = 'nic-vm-vuln-${environment}'
var vmName = take('vm-vuln-${uniqueSuffix}', 15)
var aspName = 'asp-sentinel-threat-det-${environment}'
var appName = 'app-sentinel-threat-det-${environment}'
var appInsightsName = 'appi-sentinel-threat-det-${environment}'
var dcrName = 'dcr-security-events-${environment}'

// RBAC role definition IDs
var keyVaultAdminRoleId = '00482a5a-887f-4fb3-b363-3b7fe8e74483'
var keyVaultSecretsUserRoleId = '4633458b-17de-408a-b874-0445c86b69e6'

// ============================================================================
// Module Deployments — Phase 1: Foundation (Sentinel + Networking)
// ============================================================================

module sentinel 'modules/sentinel.bicep' = {
  name: 'sentinel-deploy'
  params: {
    logAnalyticsName: logAnalyticsName
    location: location
    tags: tags
    dcrName: dcrName
  }
}

module networking 'modules/networking.bicep' = {
  name: 'networking-deploy'
  params: {
    vnetName: vnetName
    nsgName: nsgName
    pipName: pipName
    subnetName: subnetName
    location: location
    tags: tags
    logAnalyticsWorkspaceId: sentinel.outputs.workspaceResourceId
  }
}

// ============================================================================
// Module Deployments — Phase 2: Security (Key Vault)
// ============================================================================

module keyVault 'modules/key-vault.bicep' = {
  name: 'key-vault-deploy'
  params: {
    name: kvName
    location: location
    tags: tags
    logAnalyticsWorkspaceId: sentinel.outputs.workspaceResourceId
    vmAdminPassword: vmAdminPassword
  }
}

// ============================================================================
// Module Deployments — Phase 3: Compute (VM + App Service)
// ============================================================================

module virtualMachine 'modules/virtual-machine.bicep' = {
  name: 'virtual-machine-deploy'
  params: {
    vmName: vmName
    nicName: nicName
    location: location
    tags: tags
    subnetId: networking.outputs.subnetId
    pipResourceId: networking.outputs.pipResourceId
    adminPassword: vmAdminPassword
    adminUsername: vmAdminUsername
    dcrId: sentinel.outputs.dcrId
  }
}

module appService 'modules/app-service.bicep' = {
  name: 'app-service-deploy'
  params: {
    planName: aspName
    appName: appName
    appInsightsName: appInsightsName
    location: location
    tags: tags
    logAnalyticsWorkspaceId: sentinel.outputs.workspaceResourceId
  }
}

// ============================================================================
// Module Deployments — Phase 4: Monitoring (Diagnostic Settings)
// ============================================================================

module monitoring 'modules/monitoring.bicep' = {
  name: 'monitoring-deploy'
  params: {
    pipName: networking.outputs.pipName
    logAnalyticsWorkspaceId: sentinel.outputs.workspaceResourceId
  }
}

// ============================================================================
// RBAC Role Assignments
// ============================================================================

// Reference Key Vault for role assignment scoping
resource kvRef 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: kvName
  dependsOn: [keyVault]
}

// Deployer → Key Vault Administrator
resource deployerKvRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(principalId)) {
  name: guid(kvRef.id, principalId, keyVaultAdminRoleId)
  scope: kvRef
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      keyVaultAdminRoleId
    )
    principalId: principalId
    principalType: 'User'
  }
}

// VM Managed Identity → Key Vault Secrets User
resource vmKvRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kvRef.id, vmName, keyVaultSecretsUserRoleId)
  scope: kvRef
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      keyVaultSecretsUserRoleId
    )
    principalId: virtualMachine.outputs.principalId
    principalType: 'ServicePrincipal'
  }
}

// App Service Managed Identity → Key Vault Secrets User
resource appKvRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kvRef.id, appName, keyVaultSecretsUserRoleId)
  scope: kvRef
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      keyVaultSecretsUserRoleId
    )
    principalId: appService.outputs.principalId
    principalType: 'ServicePrincipal'
  }
}

// ============================================================================
// Outputs
// ============================================================================

@description('Log Analytics workspace name')
output logAnalyticsName string = sentinel.outputs.workspaceName

@description('Key Vault name')
output keyVaultName string = keyVault.outputs.resourceName

@description('Key Vault URI')
output keyVaultUri string = keyVault.outputs.uri

@description('VM name')
output vmName string = virtualMachine.outputs.resourceName

@description('App Service name')
output appServiceName string = appService.outputs.resourceName

@description('App Service hostname')
output appServiceHostname string = appService.outputs.defaultHostname

@description('Application Insights name')
output appInsightsName string = appService.outputs.appInsightsName
