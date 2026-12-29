using './main.bicep'

param environment = readEnvironmentVariable('AZURE_ENV_NAME', 'demo')
param location = readEnvironmentVariable('AZURE_LOCATION', 'eastus2')
param projectName = 'sentinel-threat-detection'
param owner = 'demo-deployer'
param rdpSourceAddress = readEnvironmentVariable('RDP_SOURCE_ADDRESS')
param enableSignInRules = readEnvironmentVariable('ENABLE_SIGN_IN_RULES', 'false') == 'true'
param vmAdminPassword = readEnvironmentVariable('VM_ADMIN_PASSWORD', '')
param vmAdminUsername = 'azureadmin'
