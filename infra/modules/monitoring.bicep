// ============================================================================
// Monitoring Module — Diagnostic Settings for raw Bicep resources
// AVM modules handle their own diagnostics via the diagnosticSettings parameter.
// This module covers resources deployed without AVM (Public IP).
// ============================================================================

@description('Public IP address name')
param pipName string

@description('Log Analytics workspace resource ID')
param logAnalyticsWorkspaceId string

// ============================================================================
// Public IP Diagnostic Settings
// ============================================================================

resource publicIp 'Microsoft.Network/publicIPAddresses@2024-01-01' existing = {
  name: pipName
}

resource pipDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-${pipName}'
  scope: publicIp
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      {
        categoryGroup: 'allLogs'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}
