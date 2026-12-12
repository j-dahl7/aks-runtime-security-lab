// AKS Cluster for Defender for Containers lab
// Note: Defender sensor is deployed separately via Helm (Deploy-Lab.ps1 step 5)
// using the chart version selected by its -DefenderHelmChartVersion parameter.

param projectName string
param location string
param kubernetesVersion string
param nodeVmSize string
param nodeCount int
param logAnalyticsWorkspaceId string
param tags object = {}

resource aks 'Microsoft.ContainerService/managedClusters@2024-09-01' = {
  name: projectName
  location: location
  tags: union({
    project: projectName
    component: 'aks'
  }, tags)
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    kubernetesVersion: kubernetesVersion
    dnsPrefix: projectName
    enableRBAC: true
    disableLocalAccounts: true
    aadProfile: {
      managed: true
      enableAzureRBAC: true
      tenantID: tenant().tenantId
    }
    apiServerAccessProfile: {
      enablePrivateCluster: true
      enablePrivateClusterPublicFQDN: false
      privateDNSZone: 'system'
    }

    agentPoolProfiles: [
      {
        name: 'nodepool1'
        count: nodeCount
        vmSize: nodeVmSize
        osType: 'Linux'
        // AKS 1.32+ resolves AzureLinux to the supported Azure Linux 3 image.
        osSKU: 'AzureLinux'
        mode: 'System'
        enableAutoScaling: false
      }
    ]

    // Enable Container Insights (OMS agent addon)
    addonProfiles: {
      omsagent: {
        enabled: true
        config: {
          logAnalyticsWorkspaceResourceID: logAnalyticsWorkspaceId
          useAADAuth: 'true'
        }
      }
      azurepolicy: {
        enabled: true
      }
    }

    // Network configuration
    networkProfile: {
      networkPlugin: 'azure'
      networkPolicy: 'azure'
      serviceCidr: '10.0.0.0/16'
      dnsServiceIP: '10.0.0.10'
    }

    // Enable workload identity
    oidcIssuerProfile: {
      enabled: true
    }

    // Security profile - workload identity only
    // Defender sensor is deployed by Deploy-Lab.ps1 with the Helm chart version it
    // selects (-DefenderHelmChartVersion), including the anti-malware collector.
    securityProfile: {
      workloadIdentity: {
        enabled: true
      }
    }
  }
}

// Diagnostic settings - send kube-audit logs to Log Analytics
resource aksDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: '${projectName}-diag'
  scope: aks
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      {
        category: 'kube-audit'
        enabled: true
      }
      {
        category: 'guard'
        enabled: true
      }
    ]
  }
}

output clusterName string = aks.name
