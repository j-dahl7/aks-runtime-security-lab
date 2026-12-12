// AKS Runtime Security Lab - Main Orchestrator
// Deploys AKS cluster with Defender for Containers, Log Analytics, and Container Insights
//
// Supported entry point from the repository root:
//   ./scripts/Deploy-Lab.ps1 -Location eastus -ApiServerAuthorizedIpRanges '<your-public-egress-ip>/32' -WhatIf
// Use that ownership-aware orchestrator for deployment. It supplies the public
// ownerToken and records the rollback manifest. Direct Bicep deployment is unsupported.
//
// Note: Defender for Containers plan enablement, drift policies, and Sentinel rules
// are configured separately via PowerShell due to REST API dependencies.

targetScope = 'subscription'

@description('Project name used for resource naming')
@minLength(3)
@maxLength(20)
param projectName string = 'aks-runtime-lab'

@description('Azure region for all resources')
param location string = 'eastus'

@description('AKS node VM size')
param nodeVmSize string = 'Standard_D4s_v3'

@description('Number of AKS nodes')
@minValue(1)
@maxValue(3)
param nodeCount int = 1

@description('Exact GA Kubernetes patch version resolved and recorded by Deploy-Lab.ps1')
param kubernetesVersion string

@description('Explicit operator egress IPv4 CIDRs for the public API server; validated by Deploy-Lab.ps1')
@minLength(1)
@maxLength(20)
param apiServerAuthorizedIpRanges array

@description('Additional tags for all resources')
param tags object = {}

@secure()
@description('Visible deployment marker used with the private receipt. This value is written to tags and is not a credential.')
param ownerToken string

var labTags = union(tags, {
  project: projectName
  environment: 'lab'
  purpose: 'aks-runtime-security-demo'
  'nlzt-owner': ownerToken
})

// ---------- Resource Group ----------
resource resourceGroup 'Microsoft.Resources/resourceGroups@2023-07-01' = {
  name: '${projectName}-rg'
  location: location
  tags: labTags
}

// ---------- Log Analytics Workspace ----------
module monitoring 'modules/monitoring.bicep' = {
  name: 'monitoring-deployment'
  scope: resourceGroup
  params: {
    projectName: projectName
    location: location
    tags: labTags
  }
}

// ---------- AKS Cluster ----------
module aks 'modules/aks.bicep' = {
  name: 'aks-deployment'
  scope: resourceGroup
  params: {
    projectName: projectName
    location: location
    kubernetesVersion: kubernetesVersion
    apiServerAuthorizedIpRanges: apiServerAuthorizedIpRanges
    nodeVmSize: nodeVmSize
    nodeCount: nodeCount
    logAnalyticsWorkspaceId: monitoring.outputs.workspaceId
    tags: labTags
  }
}

// ---------- Outputs ----------
output resourceGroupName string = resourceGroup.name
output resourceGroupId string = resourceGroup.id
output clusterName string = aks.outputs.clusterName
output workspaceId string = monitoring.outputs.workspaceId
output workspaceName string = monitoring.outputs.workspaceName
