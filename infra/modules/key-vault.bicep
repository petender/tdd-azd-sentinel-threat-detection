// ============================================================================
// Key Vault Module — Secure storage for VM admin password
// RBAC authorization enabled; operators need a separately assigned data role.
// ============================================================================

@description('Key Vault name (max 24 chars)')
param name string

@description('Azure region')
param location string

@description('Resource tags')
param tags object

@description('Log Analytics workspace resource ID for diagnostic settings')
param logAnalyticsWorkspaceId string

@secure()
@description('VM admin password to store as a secret')
param vmAdminPassword string

// ============================================================================
// Key Vault (AVM)
// ============================================================================

module keyVault 'br/public:avm/res/key-vault/vault:0.11.0' = {
  name: '${name}-deploy'
  params: {
    name: name
    location: location
    tags: tags
    enableRbacAuthorization: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    diagnosticSettings: [
      {
        workspaceResourceId: logAnalyticsWorkspaceId
      }
    ]
    secrets: [
      {
        name: 'vm-admin-password'
        value: vmAdminPassword
      }
    ]
  }
}

// ============================================================================
// Outputs
// ============================================================================

@description('Key Vault resource ID')
output resourceId string = keyVault.outputs.resourceId

@description('Key Vault name')
output resourceName string = keyVault.outputs.name

@description('Key Vault URI')
output uri string = keyVault.outputs.uri
