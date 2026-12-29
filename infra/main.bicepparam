using './main.bicep'

param environment = readEnvironmentVariable('AZURE_ENV_NAME', 'demo')
param location = readEnvironmentVariable('AZURE_LOCATION', 'eastus2')
param projectName = 'sentinel-threat-detection'
param owner = 'demo-deployer'
param vmAdminPassword = readEnvironmentVariable('VM_ADMIN_PASSWORD', '')
param vmAdminUsername = 'azureadmin'
