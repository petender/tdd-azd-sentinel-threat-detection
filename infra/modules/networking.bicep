// ============================================================================
// Networking Module — VNet + Subnet + NSG + Public IP
// Network infrastructure for the vulnerable VM demo workload.
// RDP is limited to the configured demo operator source address.
// ============================================================================

@description('Virtual network name')
param vnetName string

@description('Network security group name')
param nsgName string

@description('Public IP address name')
param pipName string

@description('Subnet name')
param subnetName string = 'snet-workload'

@description('Azure region')
param location string

@description('Resource tags')
param tags object

@description('Log Analytics workspace resource ID for diagnostic settings')
param logAnalyticsWorkspaceId string

@description('Trusted source IPv4 address or CIDR for RDP.')
param rdpSourceAddress string

// ============================================================================
// Network Security Group (AVM) — Intentionally allows RDP for demo signals
// ============================================================================

module nsg 'br/public:avm/res/network/network-security-group:0.5.0' = {
  name: '${nsgName}-deploy'
  params: {
    name: nsgName
    location: location
    tags: tags
    securityRules: [
      {
        name: 'AllowRDP-Inbound-DemoOnly'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRange: '3389'
          sourceAddressPrefix: rdpSourceAddress
          destinationAddressPrefix: '*'
        }
      }
    ]
    diagnosticSettings: [
      {
        workspaceResourceId: logAnalyticsWorkspaceId
      }
    ]
  }
}

// ============================================================================
// Virtual Network (AVM) — 10.0.0.0/16 with workload subnet 10.0.1.0/24
// ============================================================================

module vnet 'br/public:avm/res/network/virtual-network:0.5.0' = {
  name: '${vnetName}-deploy'
  params: {
    name: vnetName
    location: location
    tags: tags
    addressPrefixes: [
      '10.0.0.0/16'
    ]
    subnets: [
      {
        name: subnetName
        addressPrefix: '10.0.1.0/24'
        networkSecurityGroupResourceId: nsg.outputs.resourceId
      }
    ]
    diagnosticSettings: [
      {
        workspaceResourceId: logAnalyticsWorkspaceId
      }
    ]
  }
}

// ============================================================================
// Public IP Address (raw Bicep — no AVM module available)
// ============================================================================

resource publicIp 'Microsoft.Network/publicIPAddresses@2024-01-01' = {
  name: pipName
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

// ============================================================================
// Outputs
// ============================================================================

@description('Virtual network resource ID')
output vnetResourceId string = vnet.outputs.resourceId

@description('Virtual network name')
output vnetName string = vnet.outputs.name

@description('Workload subnet resource ID')
output subnetId string = vnet.outputs.subnetResourceIds[0]

@description('NSG resource ID')
output nsgResourceId string = nsg.outputs.resourceId

@description('NSG name')
output nsgName string = nsg.outputs.name

@description('Public IP resource ID')
output pipResourceId string = publicIp.id

@description('Public IP name')
output pipName string = publicIp.name
