// ============================================================================
// Sentinel Module — Log Analytics Workspace + Sentinel Onboarding +
// Analytics Rules + Data Collection Rule for SecurityEvent
// ============================================================================

@description('Name of the Log Analytics workspace')
param logAnalyticsName string

@description('Azure region')
param location string

@description('Resource tags')
param tags object

@description('Data collection rule name for SecurityEvent ingestion')
param dcrName string

@description('Enable rules that depend on the Entra sign-in logs connector.')
param enableSignInRules bool = false

// ============================================================================
// Log Analytics Workspace (AVM)
// ============================================================================

module logAnalytics 'br/public:avm/res/operational-insights/workspace:0.9.0' = {
  name: '${logAnalyticsName}-deploy'
  params: {
    name: logAnalyticsName
    location: location
    tags: tags
    skuName: 'PerGB2018'
    dataRetention: 30
    dailyQuotaGb: 5
  }
}

// ============================================================================
// Microsoft Sentinel Onboarding (raw Bicep — no AVM)
// ============================================================================

resource sentinelSolution 'Microsoft.OperationsManagement/solutions@2015-11-01-preview' = {
  name: 'SecurityInsights(${logAnalyticsName})'
  location: location
  properties: {
    workspaceResourceId: logAnalytics.outputs.resourceId
  }
  plan: {
    name: 'SecurityInsights(${logAnalyticsName})'
    publisher: 'Microsoft'
    product: 'OMSGallery/SecurityInsights'
    promotionCode: ''
  }
}

// Existing workspace reference for analytics rule scoping
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: logAnalyticsName
}

// Explicit Sentinel onboarding — ensures backend is fully initialized before analytics rules
resource sentinelOnboarding 'Microsoft.SecurityInsights/onboardingStates@2025-09-01' = {
  name: 'default'
  scope: workspace
  dependsOn: [sentinelSolution]
  properties: {}
}

// ============================================================================
// Sentinel Analytics Rules (5 Scheduled Rules)
// ============================================================================

// Rule 1: Brute Force RDP Attempts
resource bruteForceRule 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  name: guid('bruteForceRDP', logAnalyticsName)
  scope: workspace
  kind: 'Scheduled'
  dependsOn: [sentinelOnboarding]
  properties: {
    displayName: 'Brute Force RDP Attempts'
    description: 'Detects more than 10 failed RDP logon attempts (Event ID 4625) from a single source IP within 10 minutes. Indicates potential brute-force attack against the vulnerable VM.'
    severity: 'High'
    enabled: true
    query: '''
SecurityEvent
| where EventID == 4625 and LogonType == 10
| summarize FailedAttempts = count(), TargetAccounts = make_set(TargetAccount, 20) by IpAddress, Computer
| where FailedAttempts > 10
'''
    queryFrequency: 'PT10M'
    queryPeriod: 'PT10M'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT5H'
    suppressionEnabled: false
    tactics: [
      'CredentialAccess'
    ]
    incidentConfiguration: {
      groupingConfiguration: {
        enabled: true
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        reopenClosedIncident: false
      }
      createIncident: true
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
  }
}

// Rule 2: Anomalous Sign-In Location
resource anomalousSignInRule 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  name: guid('anomalousSignIn', logAnalyticsName)
  scope: workspace
  kind: 'Scheduled'
  dependsOn: [sentinelOnboarding]
  properties: {
    displayName: 'Anomalous Sign-In Location'
    description: 'Detects user sign-ins from multiple distinct geographic locations within 24 hours, indicating potential credential compromise or account sharing.'
    severity: 'Medium'
    enabled: enableSignInRules
    query: '''
SigninLogs
| where ResultType == "0"
| summarize Locations = dcount(Location), LocationList = make_set(Location) by UserPrincipalName
| where Locations > 1
'''
    queryFrequency: 'PT1H'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT12H'
    suppressionEnabled: false
    tactics: [
      'InitialAccess'
    ]
    incidentConfiguration: {
      groupingConfiguration: {
        enabled: true
        lookbackDuration: 'P1D'
        matchingMethod: 'AllEntities'
        reopenClosedIncident: false
      }
      createIncident: true
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
  }
}

// Rule 3: Impossible Travel Detection
resource impossibleTravelRule 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  name: guid('impossibleTravel', logAnalyticsName)
  scope: workspace
  kind: 'Scheduled'
  dependsOn: [sentinelOnboarding]
  properties: {
    displayName: 'Rapid Sign-In Location Changes'
    description: 'Detects successive sign-ins from different locations within 60 minutes. This is a heuristic, not a distance-based impossible travel determination; VPNs and mobile networks can cause false positives.'
    severity: 'High'
    enabled: enableSignInRules
    query: '''
SigninLogs
| where ResultType == "0"
| project UserPrincipalName, IPAddress, Location, TimeGenerated
| sort by UserPrincipalName, TimeGenerated asc
| serialize
| extend PrevLocation = prev(Location), PrevTime = prev(TimeGenerated), PrevUser = prev(UserPrincipalName)
| where UserPrincipalName == PrevUser
| where Location != PrevLocation
| extend TimeDiffMinutes = datetime_diff('minute', TimeGenerated, PrevTime)
| where TimeDiffMinutes > 0 and TimeDiffMinutes < 60
'''
    queryFrequency: 'PT1H'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT12H'
    suppressionEnabled: false
    tactics: [
      'InitialAccess'
      'CredentialAccess'
    ]
    incidentConfiguration: {
      groupingConfiguration: {
        enabled: true
        lookbackDuration: 'P1D'
        matchingMethod: 'AllEntities'
        reopenClosedIncident: false
      }
      createIncident: true
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
  }
}

// Rule 4: Multiple MFA Failures
resource mfaFailuresRule 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  name: guid('mfaFailures', logAnalyticsName)
  scope: workspace
  kind: 'Scheduled'
  dependsOn: [sentinelOnboarding]
  properties: {
    displayName: 'Multiple Failed Sign-Ins Requiring MFA'
    description: 'Detects more than 5 failed sign-ins requiring MFA within 30 minutes; the failure is not necessarily caused by the MFA step.'
    severity: 'Medium'
    enabled: enableSignInRules
    query: '''
SigninLogs
| where ResultType != "0"
| where AuthenticationRequirement == "multiFactorAuthentication"
| summarize MfaFailures = count() by UserPrincipalName, IPAddress
| where MfaFailures > 5
'''
    queryFrequency: 'PT30M'
    queryPeriod: 'PT30M'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT5H'
    suppressionEnabled: false
    tactics: [
      'CredentialAccess'
    ]
    incidentConfiguration: {
      groupingConfiguration: {
        enabled: true
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        reopenClosedIncident: false
      }
      createIncident: true
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
  }
}

// Rule 5: Webapp Suspicious Activity (Failed Auth Pattern)
resource webappSuspiciousRule 'Microsoft.SecurityInsights/alertRules@2025-09-01' = {
  name: guid('webappSuspicious', logAnalyticsName)
  scope: workspace
  kind: 'Scheduled'
  dependsOn: [sentinelOnboarding]
  properties: {
    displayName: 'Webapp Suspicious Activity — HTTP 4xx Spike'
    description: 'Detects more than 10 HTTP 4xx requests for an application role within 10 minutes. Investigate request details; 4xx responses are not necessarily authentication failures.'
    severity: 'Medium'
    enabled: true
    query: '''
AppRequests
| where ResultCode startswith "4"
| summarize FailedRequests = count() by AppRoleName
| where FailedRequests > 10
'''
    queryFrequency: 'PT10M'
    queryPeriod: 'PT10M'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT5H'
    suppressionEnabled: false
    tactics: [
      'InitialAccess'
      'CredentialAccess'
    ]
    incidentConfiguration: {
      groupingConfiguration: {
        enabled: true
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        reopenClosedIncident: false
      }
      createIncident: true
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
  }
}

// ============================================================================
// Data Collection Rule — SecurityEvent ingestion from VM via AMA
// ============================================================================

resource dataCollectionRule 'Microsoft.Insights/dataCollectionRules@2024-03-11' = {
  name: dcrName
  location: location
  tags: tags
  dependsOn: [sentinelOnboarding]
  properties: {
    dataSources: {
      windowsEventLogs: [
        {
          name: 'securityEvents'
          streams: [
            'Microsoft-SecurityEvent'
          ]
          xPathQueries: [
            'Security!*'
          ]
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinelWorkspace'
          workspaceResourceId: logAnalytics.outputs.resourceId
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-SecurityEvent'
        ]
        destinations: [
          'sentinelWorkspace'
        ]
      }
    ]
  }
}

// ============================================================================
// Outputs
// ============================================================================

@description('Log Analytics workspace resource ID')
output workspaceResourceId string = logAnalytics.outputs.resourceId

@description('Log Analytics workspace name')
output workspaceName string = logAnalytics.outputs.name

@description('Data collection rule resource ID')
output dcrId string = dataCollectionRule.id

@description('Data collection rule name')
output dcrName string = dataCollectionRule.name
