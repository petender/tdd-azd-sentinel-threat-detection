// ============================================================================
// Virtual Machine Module — Windows VM + NIC + Azure Monitor Agent Extension
// Deliberately vulnerable Windows Server 2022 VM for Sentinel signal generation.
// System-assigned managed identity enables Key Vault access and AMA telemetry.
// ============================================================================

@description('Virtual machine name (max 15 chars)')
param vmName string

@description('Network interface name')
param nicName string

@description('Azure region')
param location string

@description('Resource tags')
param tags object

@description('Subnet resource ID for NIC attachment')
param subnetId string

@description('Public IP resource ID for NIC attachment')
param pipResourceId string

@secure()
@description('VM admin password')
param adminPassword string

@description('VM admin username')
param adminUsername string = 'azureadmin'

@description('Data collection rule resource ID for SecurityEvent ingestion')
param dcrId string

// ============================================================================
// Network Interface (raw Bicep)
// ============================================================================

resource nic 'Microsoft.Network/networkInterfaces@2024-01-01' = {
  name: nicName
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: {
            id: subnetId
          }
          publicIPAddress: {
            id: pipResourceId
          }
          privateIPAllocationMethod: 'Dynamic'
        }
      }
    ]
  }
}

// ============================================================================
// Windows Virtual Machine (raw Bicep — no AVM module used)
// Standard_B2s with Windows Server 2022 Datacenter Azure Edition
// ============================================================================

resource vm 'Microsoft.Compute/virtualMachines@2024-03-01' = {
  name: vmName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: {
      vmSize: 'Standard_B2s'
    }
    osProfile: {
      computerName: vmName
      adminUsername: adminUsername
      adminPassword: adminPassword
    }
    storageProfile: {
      imageReference: {
        publisher: 'MicrosoftWindowsServer'
        offer: 'WindowsServer'
        sku: '2022-datacenter-azure-edition'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
        diskSizeGB: 128
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: true
      }
    }
  }
}

// ============================================================================
// Azure Monitor Agent Extension — sends SecurityEvents to Log Analytics
// ============================================================================

resource amaExtension 'Microsoft.Compute/virtualMachines/extensions@2024-03-01' = {
  parent: vm
  name: 'AzureMonitorWindowsAgent'
  location: location
  tags: tags
  properties: {
    publisher: 'Microsoft.Azure.Monitor'
    type: 'AzureMonitorWindowsAgent'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
    enableAutomaticUpgrade: true
  }
}

// ============================================================================
// Data Collection Rule Association — links VM to SecurityEvent DCR
// ============================================================================

resource dcrAssociation 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = {
  name: 'dcr-security-events-association'
  scope: vm
  properties: {
    dataCollectionRuleId: dcrId
  }
  dependsOn: [amaExtension]
}

// ============================================================================
// Outputs
// ============================================================================

@description('Virtual machine resource ID')
output resourceId string = vm.id

@description('Virtual machine name')
output resourceName string = vm.name

@description('System-assigned managed identity principal ID')
output principalId string = vm.identity.principalId
