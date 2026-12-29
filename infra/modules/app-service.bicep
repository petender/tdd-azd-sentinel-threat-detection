// ============================================================================
// App Service Module — App Service Plan + Web App + Application Insights
// Finance security-telemetry webapp on B1 Linux with system-assigned MI.
// App Insights connected to the SAME Log Analytics Workspace as Sentinel.
// ============================================================================

@description('App Service Plan name')
param planName string

@description('App Service name')
param appName string

@description('Application Insights name')
param appInsightsName string

@description('Azure region')
param location string

@description('Resource tags')
param tags object

@description('Log Analytics workspace resource ID (shared with Sentinel)')
param logAnalyticsWorkspaceId string

// ============================================================================
// Application Insights (AVM) — Workspace-based, connected to Sentinel LAW
// ============================================================================

module appInsights 'br/public:avm/res/insights/component:0.4.0' = {
  name: '${appInsightsName}-deploy'
  params: {
    name: appInsightsName
    location: location
    tags: tags
    workspaceResourceId: logAnalyticsWorkspaceId
    kind: 'web'
  }
}

// ============================================================================
// App Service Plan (AVM) — B1 Linux
// ============================================================================

module appServicePlan 'br/public:avm/res/web/serverfarm:0.4.0' = {
  name: '${planName}-deploy'
  params: {
    name: planName
    location: location
    tags: tags
    skuName: 'B1'
    skuCapacity: 1
    kind: 'linux'
    reserved: true
  }
}

// ============================================================================
// Web App — .NET 10 Finance Security-Telemetry App (AVM)
// ============================================================================

module webApp 'br/public:avm/res/web/site:0.12.0' = {
  name: '${appName}-deploy'
  params: {
    name: appName
    location: location
    tags: union(tags, { 'azd-service-name': 'web' })
    kind: 'app,linux'
    serverFarmResourceId: appServicePlan.outputs.resourceId
    managedIdentities: {
      systemAssigned: true
    }
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'DOTNETCORE|10.0'
      alwaysOn: true
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      http20Enabled: true
    }
    appSettingsKeyValuePairs: {
      APPLICATIONINSIGHTS_CONNECTION_STRING: appInsights.outputs.connectionString
      APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'Authorization=AAD'
    }
    diagnosticSettings: [
      {
        workspaceResourceId: logAnalyticsWorkspaceId
      }
    ]
  }
}

// App Service managed identity receives only Application Insights telemetry ingestion rights.
resource appInsightsExisting 'Microsoft.Insights/components@2020-02-02' existing = {
  name: appInsightsName
}

resource monitoringMetricsPublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(appInsightsExisting.id, appName, '3913510d-42f4-4e42-8a64-420c390055eb')
  scope: appInsightsExisting
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
    principalId: webApp.outputs.systemAssignedMIPrincipalId
    principalType: 'ServicePrincipal'
  }
}

// ============================================================================
// Outputs
// ============================================================================

@description('App Service resource ID')
output resourceId string = webApp.outputs.resourceId

@description('App Service name')
output resourceName string = webApp.outputs.name

@description('System-assigned managed identity principal ID')
output principalId string = webApp.outputs.systemAssignedMIPrincipalId

@description('App Service default hostname')
output defaultHostname string = webApp.outputs.defaultHostname

@description('Application Insights connection string')
output appInsightsConnectionString string = appInsights.outputs.connectionString

@description('Application Insights resource ID')
output appInsightsResourceId string = appInsights.outputs.resourceId

@description('Application Insights name')
output appInsightsName string = appInsights.outputs.name
