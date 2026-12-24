#Requires -Version 7.6

[CmdletBinding()]
param(
    # Used by this harness only. Each case runs the cleanup once in a child
    # process, because the question reads that process's standard input.
    [ValidateSet('NoTerminal', 'EmptyAnswer', 'ClosedInput', 'Yes', 'ConfirmEmptyAnswer', 'ConfirmYes')]
    [string]$QuestionCase
)

$ErrorActionPreference = 'Stop'
$sourceRoot = Split-Path -Parent $PSScriptRoot
# Copy only test inputs. A real ownership receipt must never enter this harness.
$fixture = [IO.Directory]::CreateTempSubdirectory('aks-mocked-')
$Root = $fixture.FullName
foreach ($part in @('scripts','bicep','workbook','detection','README.md')) {
    Copy-Item -LiteralPath (Join-Path $sourceRoot $part) -Destination $Root -Recurse
}
$DeployScript = Join-Path $Root 'scripts/Deploy-Lab.ps1'
$RuntimeTestScript = Join-Path $Root 'scripts/Test-RuntimeSecurity.ps1'
$AnalyticsRules = Join-Path $Root 'detection/analytics-rules.kql'
$Workbook = Join-Path $Root 'workbook/container-runtime-workbook.json'
$Readme = Join-Path $Root 'README.md'
$StatePath = Join-Path $Root '.aks-runtime-lab-state-aks-runtime-lab.json'
if (Test-Path -LiteralPath $StatePath) {
    throw 'Refusing to run the mocked safety harness over an existing ownership manifest. Use a fresh checkout.'
}
$global:AksMockSubscriptionId = '00000000-0000-0000-0000-000000000000'
$global:AksMockResourceGroupId = "/subscriptions/$global:AksMockSubscriptionId/resourceGroups/aks-runtime-lab-rg"
$global:AksMockWorkspaceResourceId = "$global:AksMockResourceGroupId/providers/Microsoft.OperationalInsights/workspaces/aks-runtime-lab-law"
$global:AksMockWorkspaceCustomerId = '11111111-1111-1111-1111-111111111111'
$global:AksMockWorkspaceKey = 'TEST-ONLY-NOT-A-REAL-WORKSPACE-KEY'
$OriginalSubscriptionConfirmation = $env:CONFIRM_SUBSCRIPTION_SCOPE
$originalExitCode = $global:LASTEXITCODE
# 1.1.1.1/32 is synthetic input for mocked Azure responses, never contacted.

function Assert-Condition {
    param([Parameter(Mandatory)][bool]$Condition, [Parameter(Mandatory)][string]$Message)
    if (-not $Condition) { throw $Message }
}

function New-MockPricingProperties {
    param([bool]$Configured)
    if (-not $Configured) {
        return [pscustomobject]@{ pricingTier = 'Free'; enablementTime = $null; freeTrialRemainingTime = 'P30D' }
    }
    return [pscustomobject]@{
        pricingTier = 'Standard'
        enforce = 'False'
        extensions = @(
            [pscustomobject]@{
                name = 'UnrelatedFutureExtension'
                isEnabled = 'False'
                additionalExtensionProperties = [pscustomobject]@{ PreserveMe = 'yes' }
            },
            [pscustomobject]@{
                name = 'ContainerSensor'
                isEnabled = 'True'
                additionalExtensionProperties = [pscustomobject]@{
                    AntiMalwareEnabled = 'True'
                    SecurityGatingEnabled = 'True'
                    PreserveSensorSetting = 'yes'
                }
            },
            [pscustomobject]@{ name = 'ContainerRegistriesVulnerabilityAssessments'; isEnabled = 'True' },
            [pscustomobject]@{ name = 'AgentlessDiscoveryForKubernetes'; isEnabled = 'True' },
            [pscustomobject]@{ name = 'ContainerIntegrityContribution'; isEnabled = 'True' }
        )
    }
}

function Reset-MockState {
    param([bool]$PricingConfigured = $false)
    Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
    $global:AksMockExternalCalls = [System.Collections.Generic.List[string]]::new()
    $global:AksMockMutationCalls = [System.Collections.Generic.List[string]]::new()
    $global:AksMockHelmShouldFail = $false
    $global:AksMockPodsReady = $true
    $global:AksMockRulePutShouldFail = $false
    $global:AksMockForeignWorkbook = $false
    $global:AksMockLegacyGatedRuleId = $null
    $global:AksMockLegacyGatedRuleExists = $false
    $global:AksMockInventoryReads = 0
    $global:AksMockCleanupFault = ''
    $global:AksMockAccessFault = ''
    $global:AksMockRules = @{}
    $global:AksMockRuleDrift = $false
    $global:AksMockRuleReads = 0
    $global:AksMockResourceGroupExists = $false
    $global:AksMockOwnerToken = $null
    $global:AksMockValuesFilePath = $null
    $global:AksMockValuesDirectory = $null
    $global:AksMockPricingProperties = New-MockPricingProperties -Configured $PricingConfigured
    $global:AksMockLastPricingBody = $null
    $global:AksMockAddServerExtension = $false
    $global:AksMockPartialPricingFailure = $false
    $global:AksMockPostWriteDrift = $false
    $global:AksMockDriftDuringDeployment = $false
    $global:AksMockDefaultVersion = '1.35'
    $global:AksMockCurrentVersion = '1.35.4'
    $global:AksMockPolicyScenario = ''
    $global:AksMockHelmVersion = 'v3.19.0'
    $global:AksMockRulePageTwo = $false
    $global:AksMockPolicyTemplateExists = $false
    $global:AksMockGroupDeleteShouldFail = $false
    $global:AksMockPricingPutShouldFail = $false
    $global:AksMockGroupExistsShouldFail = $false
    $global:AksMockCliSubscriptionId = $global:AksMockSubscriptionId
    $global:AksMockInstalledChartVersion = $null
    # 0.11 chart tags the registry served on November 13, 2026. Microsoft's
    # changelog also lists sensor 0.11.6 and 0.11.7, which were never chart tags.
    $global:AksMockPublishedChartVersions = @('0.11.4', '0.11.5', '0.11.8', '0.11.9')
}

function Get-MockPricingResponse {
    $properties = $global:AksMockPricingProperties | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    if ($properties.pricingTier -eq 'Standard') {
        $properties | Add-Member NoteProperty enablementTime '2026-09-25T12:00:00Z' -Force
        $properties | Add-Member NoteProperty freeTrialRemainingTime 'PT0S' -Force
        $properties | Add-Member NoteProperty resourcesCoverageStatus 'FullyCovered' -Force
        foreach ($extension in $properties.extensions) {
            $code = if ($global:AksMockPartialPricingFailure -and $extension.name -eq 'ContainerSensor') { 'Failed' } else { 'Succeeded' }
            $extension | Add-Member NoteProperty operationStatus ([pscustomobject]@{ code = $code; message = 'Mock provider result' }) -Force
        }
    }
    return (@{ properties = $properties } | ConvertTo-Json -Depth 30 -Compress)
}

function Add-MockCall {
    param([Parameter(Mandatory)][string]$Command, [switch]$Mutation)
    $global:AksMockExternalCalls.Add($Command)
    if ($Mutation) { $global:AksMockMutationCalls.Add($Command) }
}

function global:az {
    $arguments = @($args | ForEach-Object { [string]$_ })
    $command = 'az ' + ($arguments -join ' ')
    $methodIndex = [Array]::IndexOf($arguments, '--method')
    $restMethod = if ($methodIndex -ge 0) { $arguments[$methodIndex + 1] } else { '' }
    $isMutation =
        ($arguments[0] -eq 'deployment' -and $arguments[2] -eq 'create') -or
        ($arguments[0] -eq 'rest' -and $restMethod -in @('PUT', 'POST', 'PATCH', 'DELETE')) -or
        ($arguments[0] -eq 'aks' -and $arguments[1] -in @('get-credentials', 'update')) -or
        ($arguments[0] -eq 'tag' -and $arguments[1] -eq 'update') -or
        ($arguments[0] -eq 'group' -and $arguments[1] -eq 'delete')
    Add-MockCall -Command $command -Mutation:$isMutation
    $global:LASTEXITCODE = 0

    if ($arguments[0] -eq 'account' -and $arguments[1] -eq 'show') {
        # Simulate another process changing CLI context immediately after capture.
        # Every subsequent scoped command must use its explicit subscription.
        $global:AksMockCliSubscriptionId = '99999999-9999-9999-9999-999999999999'
        return (@{ id = $global:AksMockSubscriptionId; tenantId = '11111111-1111-1111-1111-111111111111'; name = 'Mock Subscription' } | ConvertTo-Json -Compress)
    }
    if ($arguments[0] -ne 'rest') {
        $subscriptionIndex = [Array]::IndexOf($arguments, '--subscription')
        $targetSubscription = if ($subscriptionIndex -ge 0) { $arguments[$subscriptionIndex + 1] } else { $global:AksMockCliSubscriptionId }
        if ($targetSubscription -ne $global:AksMockSubscriptionId) { throw "CLI context drift targeted a foreign subscription: $command" }
    }
    if ($arguments[0] -eq 'group' -and $arguments[1] -eq 'exists') {
        if ($global:AksMockGroupExistsShouldFail) { $global:LASTEXITCODE = 1; return 'authorization context not found' }
        return ($global:AksMockResourceGroupExists | ConvertTo-Json -Compress)
    }
    if ($arguments[0] -eq 'group' -and $arguments[1] -eq 'show') {
        if ($arguments -contains 'MC_test') {
            $owner = "$global:AksMockResourceGroupId/providers/Microsoft.ContainerService/managedClusters/aks-runtime-lab"
            if ($global:AksMockCleanupFault -eq 'node-owner') { $owner = 'other' }
            return (@{ id="/subscriptions/$global:AksMockSubscriptionId/resourceGroups/MC_test"; managedBy=$owner } | ConvertTo-Json -Compress)
        }
        if (-not $global:AksMockResourceGroupExists) {
            $global:LASTEXITCODE = 3
            return 'ERROR: (ResourceGroupNotFound) Mock group does not exist.'
        }
        return (@{
            id = $global:AksMockResourceGroupId
            name = 'aks-runtime-lab-rg'
            tags = @{ 'nlzt-owner' = $global:AksMockOwnerToken; project='aks-runtime-lab'; purpose='aks-runtime-security-demo' }
        } | ConvertTo-Json -Compress)
    }
    if ($arguments[0] -eq 'group' -and $arguments[1] -eq 'delete') {
        $subscriptionIndex = [Array]::IndexOf($arguments, '--subscription')
        if ($subscriptionIndex -lt 0 -or $arguments[$subscriptionIndex + 1] -ne $global:AksMockSubscriptionId) {
            throw 'Group deletion relied on mutable CLI context instead of the verified subscription.'
        }
        if ($global:AksMockGroupDeleteShouldFail) { $global:LASTEXITCODE = 42; return 'simulated delete failure' }
        if ($global:AksMockCleanupFault -eq 'pricing-drift') {
            $global:AksMockPricingProperties = New-MockPricingProperties -Configured $true
        }
        $global:AksMockResourceGroupExists = $false
        $global:AksMockInstalledChartVersion = $null
        return
    }
    if ($arguments[0] -eq 'deployment' -and $arguments[1] -eq 'sub') {
        if ($arguments -notcontains '--name' -or $arguments -notcontains 'kubernetesVersion=1.35.4') { throw 'Deployment omitted its name or exact recorded Kubernetes version.' }
        $ownerArgument = @($arguments | Where-Object { $_ -like 'ownerToken=*' })
        if ($ownerArgument.Count -ne 1) { throw 'Bicep deployment did not receive one ownerToken parameter.' }
        $global:AksMockOwnerToken = $ownerArgument[0].Substring('ownerToken='.Length)
        $global:AksMockResourceGroupExists = $true
        if ($global:AksMockDriftDuringDeployment) { $global:AksMockPricingProperties.pricingTier = 'Standard' }
        return (@{
            clusterName = @{ value = 'aks-runtime-lab' }
            workspaceId = @{ value = $global:AksMockWorkspaceResourceId }
            resourceGroupId = @{ value = $global:AksMockResourceGroupId }
        } | ConvertTo-Json -Compress)
    }
    if ($arguments[0] -eq 'rest') {
        $urlIndex = [Array]::IndexOf($arguments, '--url')
        $url = if ($urlIndex -ge 0) { $arguments[$urlIndex + 1] } else { '' }
        if ($restMethod -eq 'GET' -and $url -match '/policySetDefinitions/') {
            if ($global:AksMockPolicyScenario -eq 'unreadable-initiative') { $global:LASTEXITCODE = 1; return 'ERROR: (AuthorizationFailed) Cannot inspect initiative.' }
            return '{"properties":{"policyDefinitions":[{"policyDefinitionId":"/providers/Microsoft.Authorization/policyDefinitions/64def556-fbad-4622-930e-72d1d5589bf5"}]}}'
        }
        if ($restMethod -eq 'GET' -and $url -match '/Microsoft.Security/pricings/Containers') {
            return Get-MockPricingResponse
        }
        if ($restMethod -eq 'PUT' -and $url -match '/Microsoft.Security/pricings/Containers') {
            if ($global:AksMockPricingPutShouldFail) { $global:LASTEXITCODE = 43; return 'simulated pricing failure' }
            $bodyIndex = [Array]::IndexOf($arguments, '--body')
            $bodyArgument = $arguments[$bodyIndex + 1]
            $global:AksMockLastPricingBody = if ($bodyArgument.StartsWith('@')) { Get-Content -LiteralPath $bodyArgument.Substring(1) -Raw } else { $bodyArgument }
            $global:AksMockPricingProperties = ($global:AksMockLastPricingBody | ConvertFrom-Json).properties
            if ($global:AksMockAddServerExtension -and $global:AksMockPricingProperties.pricingTier -eq 'Standard') {
                $global:AksMockPricingProperties.extensions += [pscustomobject]@{ name = 'ProviderDefault'; isEnabled = 'False' }
            }
            $response = Get-MockPricingResponse
            if ($global:AksMockPostWriteDrift -and $global:AksMockPricingProperties.pricingTier -eq 'Standard') {
                $global:AksMockPricingProperties.extensions += [pscustomobject]@{ name = 'ConcurrentChange'; isEnabled = 'True' }
            }
            return $response
        }
        if ($restMethod -eq 'GET' -and $url -match '/alertRules\?') {
            if ($global:AksMockRulePageTwo) {
                if ($url.EndsWith('&page=2')) {
                    return '{"value":[{"name":"foreign","properties":{"displayName":"LAB - Binary Drift Across Namespaces"}}]}'
                }
                return (@{value=@();nextLink="$url&page=2"} | ConvertTo-Json -Compress)
            }
            return '{"value":[]}'
        }
        if (
            $restMethod -eq 'GET' -and
            $global:AksMockLegacyGatedRuleExists -and
            $global:AksMockLegacyGatedRuleId -and
            $url -match "/alertRules/$([regex]::Escape($global:AksMockLegacyGatedRuleId))\?"
        ) {
            return (@{
                name = $global:AksMockLegacyGatedRuleId
                properties = @{
                    displayName = 'LAB - Vulnerable Image Deployment Attempted'
                    description = "deprecated [Owner: $global:AksMockOwnerToken]"
                }
            } | ConvertTo-Json -Depth 5 -Compress)
        }
        if (
            $restMethod -eq 'DELETE' -and
            $global:AksMockLegacyGatedRuleId -and
            $url -match "/alertRules/$([regex]::Escape($global:AksMockLegacyGatedRuleId))\?"
        ) {
            $global:AksMockLegacyGatedRuleExists = $false
            return
        }
        if ($restMethod -eq 'GET' -and $global:AksMockRules.ContainsKey($url)) {
            $global:AksMockRuleReads++
            $stored = $global:AksMockRules[$url]
            if ($global:AksMockRuleDrift -and $global:AksMockRuleReads -eq 4) {
                $stored.properties.enabled = -not $stored.properties.enabled
            }
            return ($stored | ConvertTo-Json -Depth 20 -Compress)
        }
        if ($restMethod -eq 'GET' -and $url -match '/workbooks/' -and $global:AksMockForeignWorkbook) {
            return '{"name":"foreign","properties":{"displayName":"Foreign"},"tags":{"nlzt-owner":"foreign"}}'
        }
        if ($restMethod -eq 'GET') {
            $global:LASTEXITCODE = 3
            return 'ERROR: (ResourceNotFound) Mock resource does not exist.'
        }
        if ($restMethod -eq 'PUT' -and $url -match '/alertRules/' -and $global:AksMockRulePutShouldFail) {
            $global:LASTEXITCODE = 42
            return 'simulated rule failure'
        }
        if ($restMethod -eq 'PUT' -and $url -match '/alertRules/') {
            $bodyArgument = $arguments[[Array]::IndexOf($arguments,'--body') + 1]
            if (-not $bodyArgument.StartsWith('@')) { throw 'Rule bodies must be passed as a file; cmd.exe cuts inline JSON on Windows.' }
            $payload = Get-Content -LiteralPath $bodyArgument.Substring(1) -Raw | ConvertFrom-Json
            $payload | Add-Member NoteProperty name ([uri]$url).Segments[-1]
            $global:AksMockRules[$url] = $payload
        }
        return
    }
    if ($arguments[0] -eq 'aks' -and $arguments[1] -eq 'get-versions') {
        return (@{ values = @(@{ version = $global:AksMockDefaultVersion; isDefault = $true; isPreview = $false; patchVersions = @{ "$global:AksMockDefaultVersion.4" = @{} } }) } | ConvertTo-Json -Depth 8 -Compress)
    }
    if ($arguments[0] -eq 'aks' -and $arguments[1] -eq 'show') {
        return (@{
            id = "$global:AksMockResourceGroupId/providers/Microsoft.ContainerService/managedClusters/aks-runtime-lab"
            resourceUid = $(if ($global:AksMockCleanupFault -eq 'uid') { 'replaced' } else { 'immutable-arm-id' })
            nodeResourceGroup = 'MC_test'
            currentKubernetesVersion = $global:AksMockCurrentVersion
            privateFqdn = 'owned.eastus.azmk8s.io'
            apiServerAccessProfile = @{
                enablePrivateCluster = $global:AksMockAccessFault -ne 'public'
                enablePrivateClusterPublicFqdn = $global:AksMockAccessFault -eq 'dns'
            }
            disableLocalAccounts = $global:AksMockAccessFault -ne 'local'
            aadProfile = @{
                managed = $global:AksMockAccessFault -ne 'unmanaged'
                enableAzureRbac = $global:AksMockAccessFault -ne 'rbac'
                tenantId = $(if ($global:AksMockAccessFault -eq 'tenant') { 'foreign' } else { '11111111-1111-1111-1111-111111111111' })
            }
            location = 'eastus'
            tags = @{}
            securityProfile = @{
                defender = @{
                    logAnalyticsWorkspaceResourceId = $global:AksMockWorkspaceResourceId
                    securityMonitoring = @{ enabled = $true }
                }
            }
        } | ConvertTo-Json -Depth 10 -Compress)
    }
    if ($arguments[0] -eq 'policy' -and $arguments[1] -eq 'assignment') {
        if ($arguments -notcontains '--filter' -or $arguments -notcontains 'atScope()') { throw 'Inherited policy assignments were not requested.' }
        if ($global:AksMockPolicyScenario -eq 'inherited') { return '[{"id":"/providers/Microsoft.Management/managementGroups/lab/providers/Microsoft.Authorization/policyAssignments/defender","policyDefinitionId":"/providers/Microsoft.Authorization/policyDefinitions/64def556-fbad-4622-930e-72d1d5589bf5"}]' }
        if ($global:AksMockPolicyScenario -in @('initiative', 'unreadable-initiative')) { return '[{"id":"/providers/Microsoft.Management/managementGroups/lab/providers/Microsoft.Authorization/policyAssignments/initiative","policyDefinitionId":"/providers/Microsoft.Management/managementGroups/lab/providers/Microsoft.Authorization/policySetDefinitions/defender"}]' }
        return '[]'
    }
    if ($arguments[0] -eq 'monitor' -and $arguments[1] -eq 'log-analytics') {
        if ($arguments -contains 'get-shared-keys') { throw 'The identity-based sensor must never retrieve a workspace shared key.' }
        return $global:AksMockWorkspaceCustomerId
    }
    if ($arguments[0] -eq 'resource' -and $arguments[1] -eq 'list') {
        if ($arguments -contains 'MC_test') {
            $tags = @{'aks-managed-cluster-name'='aks-runtime-lab';'aks-managed-cluster-rg'='aks-runtime-lab-rg'}
            if ($global:AksMockCleanupFault -eq 'node-item') { $tags = @{'aks-managed-cluster-name'='another-cluster';'aks-managed-cluster-rg'='another-rg'} }
            # Tag shapes recorded from real AKS managed groups: only the load balancer, public IPs and
            # network security group carry the cluster labels.
            $node = "/subscriptions/$global:AksMockSubscriptionId/resourceGroups/MC_test/providers"
            return ConvertTo-Json -InputObject @(
                @{ id="$node/Microsoft.Network/loadBalancers/kubernetes"; tags=$tags }
                @{ id="$node/Microsoft.Compute/virtualMachineScaleSets/pool"; tags=@{'aks-managed-poolName'='nodepool1'} }
                @{ id="$node/Microsoft.ManagedIdentity/userAssignedIdentities/aks-runtime-lab-agentpool"; tags=$null }
            ) -Depth 6 -Compress
        }
        if ($arguments -notcontains '--resource-type') {
            $global:AksMockInventoryReads++
            $tags = @{'nlzt-owner'=$global:AksMockOwnerToken}
            $inventory = @(
                @{ id="$global:AksMockResourceGroupId/providers/Microsoft.ContainerService/managedClusters/aks-runtime-lab"; tags=$tags },
                @{ id=$global:AksMockWorkspaceResourceId; tags=$tags },
                @{ id="$global:AksMockResourceGroupId/providers/Microsoft.OperationsManagement/solutions/ContainerInsights(aks-runtime-lab-law)"; tags=$tags }
                @{ id="$global:AksMockResourceGroupId/providers/Microsoft.OperationsManagement/solutions/SecurityInsights(aks-runtime-lab-law)"; tags=$null }
            )
            if ($global:AksMockCleanupFault -eq 'incomplete') { return '{}' }
            if ($global:AksMockCleanupFault -eq 'extra' -and $global:AksMockInventoryReads -eq 2) {
                $inventory += @{id='unrelated';tags=$tags}
            }
            return ConvertTo-Json -InputObject $inventory -Depth 10 -Compress
        }
        if ($global:AksMockForeignWorkbook) {
            return '[{"name":"foreign-workbook","tags":{"hidden-title":"Container Runtime Security Dashboard"}}]'
        }
        return '[]'
    }
}

function global:kubelogin {
    if (($args -join ' ') -cne "convert-kubeconfig -l azurecli --context nlzt-$global:AksMockOwnerToken") {
        throw 'kubelogin must convert only the requested lab context.'
    }
    Add-MockCall -Command 'kubelogin convert-kubeconfig' -Mutation
    $global:LASTEXITCODE = 0
}

function global:kubectl {
    $arguments = @($args | ForEach-Object { [string]$_ })
    # The verified context deliberately differs from ProjectName; a subsequent
    # default-context switch must not redirect any post-proof operation.
    $capturingContext = $arguments[0] -eq 'config' -and $arguments[1] -eq 'current-context'
    if (-not $capturingContext -and ($arguments[0] -ne '--context' -or $arguments[1] -ne "nlzt-$global:AksMockOwnerToken")) {
        throw 'Kubernetes operation followed mutable current context instead of the captured identity context.'
    }
    if ($arguments[0] -eq '--context') { $arguments = $arguments[2..($arguments.Count-1)] }
    Add-MockCall -Command ('kubectl ' + ($arguments -join ' ')) -Mutation:($arguments[0] -eq 'delete')
    $global:LASTEXITCODE = 0
    if ($arguments[0] -eq 'config') {
        if ($arguments[1] -eq 'current-context') { return "nlzt-$global:AksMockOwnerToken" }
        if (($arguments -join ' ') -match 'certificate-authority-data') { return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('mock-ca')) }
        if (($arguments -join ' ') -match 'insecure-skip-tls') { return 'false' }
        return 'https://owned.eastus.azmk8s.io:443'
    }
    if ($arguments[0] -eq 'get' -and $arguments[1] -eq 'namespace' -and $arguments[2] -eq 'kube-system') { return '{"metadata":{"uid":"immutable-kube-id"}}' }
    if ($arguments[1] -eq 'crd' -and $arguments[2] -eq 'policytemplates.defender.microsoft.com') {
        if ($arguments[0] -eq 'get' -and $global:AksMockPolicyTemplateExists) {
            return 'customresourcedefinition.apiextensions.k8s.io/policytemplates.defender.microsoft.com'
        }
        if ($arguments[0] -eq 'delete') { $global:AksMockPolicyTemplateExists = $false }
        return
    }
    if ($arguments[0] -eq 'get' -and $arguments[1] -eq 'pods') {
        $ready = [bool]$global:AksMockPodsReady
        $phase = if ($ready) { 'Running' } else { 'Pending' }
        return (@{
            items = @(@{
                metadata = @{ name = 'microsoft-defender-publisher-test' }
                status = @{
                    phase = $phase
                    containerStatuses = @(@{ name = 'sensor'; ready = $ready })
                }
            })
        } | ConvertTo-Json -Depth 8 -Compress)
    }
}

function global:helm {
    $arguments = @($args | ForEach-Object { [string]$_ })
    if ($arguments[0] -eq 'version') { $global:LASTEXITCODE = 0; return $global:AksMockHelmVersion }
    $versionIndex = [Array]::IndexOf($arguments, '--version')
    $chartVersion = if ($versionIndex -ge 0) { $arguments[$versionIndex + 1] } else { $null }
    if ($arguments[0] -eq 'show') {
        # Registry lookup only: no cluster context, never a mutation.
        Add-MockCall -Command ('helm ' + ($arguments -join ' '))
        if (($arguments -join ' ') -cne "show chart oci://mcr.microsoft.com/azuredefender/microsoft-defender-for-containers --version $chartVersion") {
            throw 'Unexpected Helm registry lookup.'
        }
        if ($chartVersion -notin $global:AksMockPublishedChartVersions) { $global:LASTEXITCODE = 1; return }
        $global:LASTEXITCODE = 0
        return "apiVersion: v2`nname: microsoft-defender-for-containers`nversion: $chartVersion"
    }
    $contextIndex = [Array]::IndexOf($arguments, '--kube-context')
    if ($contextIndex -lt 0 -or $arguments[$contextIndex + 1] -ne "nlzt-$global:AksMockOwnerToken") {
        throw 'Helm operation followed mutable current context instead of the captured identity context.'
    }
    Add-MockCall -Command ('helm ' + ($arguments -join ' ')) -Mutation:($arguments[0] -eq 'upgrade')
    $global:LASTEXITCODE = 0
    if ($arguments[0] -eq 'list') {
        if (-not $global:AksMockInstalledChartVersion) { return '[]' }
        return (ConvertTo-Json -Compress -InputObject @(@{
            name = 'defender-k8s'
            namespace = 'mdc'
            status = 'deployed'
            chart = "microsoft-defender-for-containers-$global:AksMockInstalledChartVersion"
        }))
    }
    if ($arguments[0] -ne 'upgrade') { return }
    if (-not $chartVersion) { throw 'Helm was not given an exact chart version.' }
    if ($chartVersion -notin $global:AksMockPublishedChartVersions) {
        throw "Helm was asked to install a chart version the registry lookup should have refused first: '$chartVersion'"
    }

    $valuesIndex = [Array]::IndexOf($arguments, '--values')
    if ($valuesIndex -lt 0) { throw 'Helm was not given a values file.' }
    $valuesPath = $arguments[$valuesIndex + 1]
    $global:AksMockValuesFilePath = $valuesPath
    $global:AksMockValuesDirectory = Split-Path -Parent $valuesPath
    if (-not (Test-Path -LiteralPath $valuesPath)) { throw 'Helm values file did not exist.' }
    if (($arguments -join ' ') -like "*$global:AksMockWorkspaceKey*") { throw 'Workspace key leaked into process arguments.' }
    $rollbackFlag = if ($global:AksMockHelmVersion -like 'v4.*') { '--rollback-on-failure' } else { '--atomic' }
    if ($arguments -notcontains $rollbackFlag) { throw 'Helm did not use its supported rollback flag.' }
    $values = Get-Content -LiteralPath $valuesPath -Raw | ConvertFrom-Json
    $sensorValues = $values.'microsoft-defender-for-containers-sensor'
    if ($sensorValues.omsagent -or -not $sensorValues.antimalwareCollector.enabled -or -not $values.global.cloudIdentifiers.Azure.subscriptionId) {
        throw 'Sensor values included legacy keys or omitted required identity/antimalware settings.'
    }
    if ($global:AksMockHelmShouldFail) { $global:LASTEXITCODE = 42; return }
    $global:AksMockInstalledChartVersion = $chartVersion
}

function global:Start-Sleep { param() }

try {
    if ($QuestionCase) {
        Reset-MockState -PricingConfigured $true
        & $DeployScript -SkipSentinel *> $null
        $beforeQuestion = $global:AksMockMutationCalls.Count
        $cleanup = @{ Destroy = $true }
        if ($QuestionCase -like 'Confirm*') { $cleanup.Confirm = $true }
        $question = $null
        try { & $DeployScript @cleanup *> $null } catch { $question = $_ }
        $changes = @($global:AksMockMutationCalls | Select-Object -Skip $beforeQuestion)
        if ($QuestionCase -like '*Yes') {
            Assert-Condition ($null -eq $question -and $changes.Count -eq 1 -and $changes[0] -like 'az group delete *' -and
                -not $global:AksMockResourceGroupExists -and -not (Test-Path -LiteralPath $StatePath)) "A clear yes did not finish the cleanup: $question"
        }
        else {
            Assert-Condition ($changes.Count -eq 0 -and $global:AksMockResourceGroupExists -and (Test-Path -LiteralPath $StatePath)) "Cleanup changed something without a yes to its question: $changes"
            # A closed input ends in an error of the PowerShell host, so any error counts there.
            $reason = if ($QuestionCase -eq 'NoTerminal') { 'NonInteractive' } elseif ($QuestionCase -eq 'ClosedInput') { '.' } else { 'Deletion declined' }
            Assert-Condition ($null -ne $question -and $question.Exception.Message -match $reason) "Cleanup did not stop at its question: $question"
        }
        Write-Host "PASS: cleanup question, case $QuestionCase."
        return
    }
    $enableHelp = Get-Help $DeployScript -Parameter EnableSentinelRules | Out-String
    Assert-Condition ($enableHelp -match 'Without this switch' -and $enableHelp -match 'disabled') 'Get-Help does not explain default-disabled Sentinel rules.'
    $deploySource = Get-Content -LiteralPath $DeployScript -Raw
    Assert-Condition ($deploySource -match "(?m)^\`$DefenderHelmChartDefaultVersion = '(?<version>[0-9]+\.[0-9]+\.[0-9]+)'\r?$") 'Deploy script lacks one exact default Defender chart version.'
    $defaultChartVersion = $Matches.version
    $olderChartVersion = '0.11.5'
    Assert-Condition ($defaultChartVersion -ne $olderChartVersion) 'Chart fixtures need an explicit version that differs from the script default.'
    Reset-MockState
    Assert-Condition ($defaultChartVersion -in $global:AksMockPublishedChartVersions) 'The script default chart version is not in the mocked registry tag list. Confirm the registry serves it, then update the fixture.'
    $chartHelp = (Get-Help $DeployScript -Parameter DefenderHelmChartVersion | Out-String) -replace '\s+', ' '
    Assert-Condition ($chartHelp -match "script default \($([regex]::Escape($defaultChartVersion))\)" -and $chartHelp -match 'rerun keeps the chart version') 'Get-Help does not explain the chart default and rerun behavior.'
    $readmeSource = (Get-Content -LiteralPath $Readme -Raw) -replace '\s+', ' '
    Assert-Condition ($readmeSource -match '`-DefenderHelmChartVersion`' -and $readmeSource -match "first deployment installs ``$([regex]::Escape($defaultChartVersion))``") 'README does not document the chart parameter with the script default.'
    $runtimeSource = Get-Content -LiteralPath $RuntimeTestScript -Raw
    $analyticsSource = Get-Content -LiteralPath $AnalyticsRules -Raw
    $workbookSource = Get-Content -LiteralPath $Workbook -Raw
    Assert-Condition ($runtimeSource -match "\[string\]\`$ProjectName\s*=\s*'aks-runtime-lab'") 'Runtime helper lacks ProjectName boundary.'
    Assert-Condition ($runtimeSource -match "\[string\]\`$Namespace\s*=\s*'runtime-security-tests'") 'Runtime helper lacks namespace boundary.'
    Assert-Condition ($runtimeSource -match 'chmod \+x /tmp/eicar\.com' -and $runtimeSource -match '"/tmp/eicar\.com"') 'Anti-malware test does not attempt EICAR execution.'
    Assert-Condition ($runtimeSource -match 'mcr\.microsoft\.com/mdc/dev/defender-admission-controller/test-images:one-high') 'Gated deployment does not use Microsoft''s documented test image.'
    Assert-Condition ($runtimeSource -match 'Admission Monitoring') 'Gated deployment results are not routed to Admission Monitoring.'
    Assert-Condition ($runtimeSource -notmatch 'nginx:1\.14\.0') 'Runtime helper still relies on a stale arbitrary image tag.'
    Assert-Condition ($analyticsSource -notmatch 'GatedDeployment|Vulnerable Image Deployment Attempted') 'Standalone rules still invent a gated-deployment SecurityAlert schema.'
    Assert-Condition ($workbookSource -notmatch '"GatedDeployment"') 'Workbook still queries an undocumented gated-deployment alert type.'
    Assert-Condition ($runtimeSource -match 'cp /bin/busybox /tmp/nlzt-drift/busybox' -and $runtimeSource -notmatch 'drift-binary.sh') 'Drift exercise must execute a copied ELF, not an in-image script interpreter.'
    Assert-Condition ($runtimeSource -match 'nginx:1\.30-alpine@sha256:[0-9a-f]{64}') 'Runtime image lost its reviewed digest pin.'
    Assert-Condition ($workbookSource -notmatch 'RequestURI !has') 'Workbook suppresses exec activity by namespace.'
    Assert-Condition ($analyticsSource -notmatch 'RequestURI !has "kube-system"') 'Interactive kube-system execution is still suppressed.'
    $null = $workbookSource | ConvertFrom-Json
    # Ignore the deployment-only empty table used before ingestion starts.
    $authored = [regex]::Matches($analyticsSource, '(?ms)^(SecurityAlert|AzureDiagnostics)\r?\n.*?(?=\r?\n\r?\n|\z)')
    $embedded = [regex]::Matches($deploySource, "(?ms)query\s*=\s*@'\r?\n(.*?)\r?\n'@")
    Assert-Condition ($authored.Count -eq 3 -and $embedded.Count -eq 3) 'Expected three standalone and deployed queries.'
    for ($i=0; $i -lt 3; $i++) {
        $query = $embedded[$i].Groups[1].Value -replace '(?m)^union isfuzzy=true .*?, \(SecurityAlert \| where ingestion_time\(\) > ago\(10m\)\)\r?$', ('SecurityAlert' + [Environment]::NewLine + '| where ingestion_time() > ago(10m)')
        $left = $authored[$i].Value.Trim() -replace '\s+', ' '
        Assert-Condition (($query.Trim() -replace '\s+', ' ') -ceq $left) "Rule $i differs from the authored KQL."
    }

    Reset-MockState
    $global:AksMockDefaultVersion = '1.31'
    $oldVersionError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $oldVersionError = $_ }
    Assert-Condition ($oldVersionError.Exception.Message -match 'No supported GA Kubernetes patch' -and $global:AksMockMutationCalls.Count -eq 0) 'AKS below 1.32 bypassed the Azure Linux 3 version floor.'

    Reset-MockState
    $env:CONFIRM_SUBSCRIPTION_SCOPE = 'ENABLE-DEFENDER-FOR-CONTAINERS'
    $global:AksMockAddServerExtension = $true
    & $DeployScript -SkipSentinel *> $null
    $appliedState = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    Assert-Condition (@($appliedState.pricingApplied.extensions | Where-Object name -eq 'ProviderDefault').Count -eq 1) 'PUT response defaults were not recorded as applied state.'
    Assert-Condition ($global:AksMockLastPricingBody -notmatch '\[null|enablementTime|operationStatus|freeTrialRemainingTime') 'Pricing PUT included null or response-only fields.'
    & $DeployScript -Destroy -Confirm:$false *> $null
    Assert-Condition ($global:AksMockPricingProperties.pricingTier -eq 'Free' -and -not (Test-Path -LiteralPath $StatePath)) 'Documented response metadata/defaults blocked cleanup.'

    Reset-MockState
    $global:AksMockPartialPricingFailure = $true
    $partialError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $partialError = $_ }
    Assert-Condition ($partialError.Exception.Message -match 'did not report successful application') 'A failed extension status was accepted.'
    Assert-Condition ($global:AksMockPricingProperties.pricingTier -eq 'Free') 'Known partial write was not rolled back to the captured state.'

    Reset-MockState
    $global:AksMockPostWriteDrift = $true
    $driftError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $driftError = $_ }
    Assert-Condition ($driftError.Exception.Message -match 'shared setting changed') 'A post-write concurrent change was not detected.'
    $pricingWrites = @($global:AksMockMutationCalls | Where-Object { $_ -match 'rest --method PUT.*pricings/Containers' })
    Assert-Condition ($pricingWrites.Count -eq 1 -and $global:AksMockPricingProperties.pricingTier -eq 'Standard') 'Rollback overwrote concurrent pricing.'
    Assert-Condition (Test-Path -LiteralPath $StatePath) 'Concurrent pricing discarded the recovery manifest.'

    Reset-MockState
    $global:AksMockDriftDuringDeployment = $true
    $driftError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $driftError = $_ }
    Assert-Condition ($driftError.Exception.Message -match 'changed during infrastructure deployment') 'Pricing was not rechecked immediately before writing.'
    Assert-Condition (@($global:AksMockMutationCalls | Where-Object { $_ -match 'rest --method PUT.*pricings/Containers' }).Count -eq 0) 'A pricing change during deployment was overwritten.'

    Reset-MockState
    & $DeployScript -SkipSentinel *> $null
    $legacyState = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    $legacyState.PSObject.Properties.Remove('pricingApplied')
    $legacyState.pricingDesired.extensions = @($null) + @($legacyState.pricingDesired.extensions)
    $legacyState | ConvertTo-Json -Depth 40 | Set-Content -LiteralPath $StatePath
    $beforeLegacy = $global:AksMockMutationCalls.Count
    $blocked = $false
    try { & $DeployScript -Destroy -Confirm:$false *> $null } catch { $blocked = $_.Exception.Message -match 'pricing receipt' }
    Assert-Condition ($blocked -and $global:AksMockMutationCalls.Count -eq $beforeLegacy) 'Legacy state permitted automatic cleanup.'

    foreach ($unknownLevel in @('top', 'extension')) {
        Reset-MockState -PricingConfigured $true
        if ($unknownLevel -eq 'top') { $global:AksMockPricingProperties | Add-Member NoteProperty futureSetting 'unknown' }
        else { $global:AksMockPricingProperties.extensions[0] | Add-Member NoteProperty futureSetting 'unknown' }
        $unknownError = $null
        try { & $DeployScript -SkipSentinel *> $null } catch { $unknownError = $_ }
        Assert-Condition ($null -ne $unknownError -and $global:AksMockMutationCalls.Count -eq 0) "Unknown $unknownLevel pricing data allowed mutations."
    }

    foreach ($policyCase in @('inherited', 'initiative', 'unreadable-initiative')) {
        Reset-MockState -PricingConfigured $true
        $global:AksMockPolicyScenario = $policyCase
        $policyError = $null
        try { & $DeployScript -SkipSentinel *> $null } catch { $policyError = $_ }
        Assert-Condition ($null -ne $policyError) "Policy case $policyCase did not stop sensor provisioning."
        Assert-Condition (@($global:AksMockMutationCalls | Where-Object { $_ -match '^(az aks update|az tag update|helm upgrade)' }).Count -eq 0) "Policy case $policyCase changed the managed sensor."
    }

    Reset-MockState -PricingConfigured $true
    $global:AksMockHelmVersion = 'v4.1.0'
    & $DeployScript -SkipSentinel *> $null
    $recordedVersion = (Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json).kubernetesVersion
    Assert-Condition ($recordedVersion -eq '1.35.4') 'Default GA patch was not recorded.'
    $global:AksMockDefaultVersion = '1.36'
    & $DeployScript -SkipSentinel *> $null
    Assert-Condition ((Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json).kubernetesVersion -eq $recordedVersion) 'A new regional default silently upgraded an owned rerun.'
    $versionError = $null
    try { & $DeployScript -KubernetesVersion '1.36.4' -SkipSentinel *> $null } catch { $versionError = $_ }
    Assert-Condition ($versionError.Exception.Message -match 'recorded Kubernetes version') 'An explicit upgrade bypassed the owned version boundary.'
    $global:AksMockCurrentVersion = '1.36.4'
    $versionError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $versionError = $_ }
    Assert-Condition ($versionError.Exception.Message -match 'implicit upgrade or downgrade') 'A live version change allowed Bicep to restore an older version.'

    Reset-MockState -PricingConfigured $true
    $stage = & $DeployScript -PreparePrivateAccess 6>&1 | Out-String
    $pending = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    Assert-Condition ($pending.runtimeProof.pendingPrivateAccess -and $pending.accessMode -eq 'PrivateEntra') 'Private access receipt missing.'
    Assert-Condition (-not ($global:AksMockMutationCalls -match 'get-credentials|helm|kubelogin|rest --method PUT')) 'Preparation exceeded its scope.'
    & $DeployScript -SkipSentinel *> $null
    $resumed = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    Assert-Condition (-not $resumed.runtimeProof.pendingPrivateAccess -and $resumed.runtimeProof.kubeSystemUid) 'Private resume did not prove Kubernetes identity.'
    foreach ($badRange in @('0.0.0.0/0','1.1.1.1/32')) {
        $rangeError = $null
        try { & $DeployScript -ApiServerAuthorizedIpRanges @($badRange) *> $null } catch { $rangeError = $_ }
        Assert-Condition ($null -ne $rangeError) 'Deprecated public ranges must be rejected.'
    }

    Reset-MockState
    $global:AksMockPolicyTemplateExists = $true
    $preview = & $DeployScript -WhatIf -SkipSentinel 6>&1 | Out-String
    Assert-Condition ($global:AksMockMutationCalls.Count -eq 0) "WhatIf mutated state: $($global:AksMockMutationCalls -join '; ')"
    Assert-Condition ($preview -match 'Deployment Preview Only' -and $preview -notmatch 'Deployment Complete') 'Preview output was misleading.'
    Assert-Condition (-not (Test-Path -LiteralPath $StatePath)) 'WhatIf wrote a manifest.'
    Assert-Condition $global:AksMockPolicyTemplateExists 'WhatIf removed a stale CRD.'

    $destroyRejected = $false
    try { & $DeployScript -Destroy -WhatIf *> $null } catch { $destroyRejected = $_.Exception.Message -match 'requires the exact ownership manifest' }
    Assert-Condition $destroyRejected 'Destroy preview without a manifest was not rejected.'

    Reset-MockState
    Remove-Item Env:\CONFIRM_SUBSCRIPTION_SCOPE -ErrorAction SilentlyContinue
    $billingError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $billingError = $_ }
    Assert-Condition ($billingError.Exception.Message -match 'CONFIRM_SUBSCRIPTION_SCOPE=ENABLE-DEFENDER-FOR-CONTAINERS') 'Paid-plan gate did not fail closed.'
    Assert-Condition ($global:AksMockMutationCalls.Count -eq 0) 'Paid-plan gate allowed a mutation.'
    Assert-Condition (-not (Test-Path -LiteralPath $StatePath)) 'Paid-plan gate wrote a manifest.'

    Reset-MockState -PricingConfigured $true
    $global:AksMockPolicyTemplateExists = $true
    $conflict = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $conflict = $_ }
    Assert-Condition ($conflict.Exception.Message -match 'Cluster-wide resource conflict.*policytemplates') 'CRD conflict was not inventoried.'
    Assert-Condition ($global:AksMockPolicyTemplateExists -and -not ($global:AksMockMutationCalls -match '^(kubectl delete|helm upgrade|az aks update|az tag update)')) 'Foreign CRD allowed a sensor mutation.'
    Reset-MockState -PricingConfigured $true
    $configuredOutput = & $DeployScript -SkipSentinel 6>&1 | Out-String
    Assert-Condition ($configuredOutput -match 'Deployment Complete') 'Configured deployment did not complete.'
    Assert-Condition (($global:AksMockMutationCalls -join "`n") -notmatch 'pricings/Containers') 'Configured pricing was rewritten.'
    Assert-Condition (Test-Path -LiteralPath $StatePath) 'Deployment did not retain its ownership manifest.'
    $recordedIdentity = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    Assert-Condition ($recordedIdentity.runtimeProof.clusterResourceUid -eq 'immutable-arm-id' -and $recordedIdentity.runtimeProof.kubeSystemUid -eq 'immutable-kube-id') 'Deployment did not record both immutable cluster IDs.'
    $beforeRerun = $global:AksMockMutationCalls.Count
    foreach ($fault in @('public','dns','local','unmanaged','rbac','tenant')) {
        $global:AksMockAccessFault = $fault
        $failure = $null
        try { & $DeployScript -SkipSentinel *> $null } catch { $failure = $_ }
        Assert-Condition ($failure -and $global:AksMockMutationCalls.Count -eq $beforeRerun) "Private access drift was accepted: $fault"
    }
    $global:AksMockAccessFault = ''
    & $DeployScript -SkipSentinel *> $null
    $rerunIdentity = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    Assert-Condition ($rerunIdentity.accessMode -eq 'PrivateEntra') 'Owned rerun changed authentication.'
    foreach ($phase in @('Planned','Attempted',$null)) {
        $interrupted = Get-Content $StatePath -Raw | ConvertFrom-Json
        $interrupted.pricingBefore = @{ pricingTier = 'Free' }
        $interrupted.pricingPhase = $phase
        $interrupted | ConvertTo-Json -Depth 40 | Set-Content $StatePath
        $blocked = $false
        try { & $DeployScript -Destroy -Confirm:$false *> $null } catch { $blocked = $_.Exception.Message -match 'pricing receipt' }
        Assert-Condition ($blocked -and -not ($global:AksMockMutationCalls -match 'pricings/Containers|group delete')) 'An interrupted run adopted another operators pricing.'
    }
    $rerunIdentity | ConvertTo-Json -Depth 40 | Set-Content $StatePath
    $beforePreviewMutationCount = $global:AksMockMutationCalls.Count
    $cleanupPreview = & $DeployScript -Destroy -WhatIf 6>&1 | Out-String
    Assert-Condition ($global:AksMockMutationCalls.Count -eq $beforePreviewMutationCount) 'Destroy WhatIf performed a mutation.'
    Assert-Condition ($cleanupPreview -match 'Cleanup preview complete' -and $cleanupPreview -match 'MC_test' -and $cleanupPreview -match 'ContainerInsights' -and
        $cleanupPreview -match 'SecurityInsights' -and $cleanupPreview -match 'no AKS cluster label\): .+agentpool') 'Destroy preview did not show both inventories.'
    foreach ($fault in @('uid','incomplete','extra','node-owner','node-item')) {
        $global:AksMockCleanupFault = $fault
        $global:AksMockInventoryReads = 0
        $blocked = $false
        try { & $DeployScript -Destroy -Confirm:$false *> $null } catch { $blocked = $true }
        Assert-Condition ($blocked -and $global:AksMockMutationCalls.Count -eq $beforePreviewMutationCount -and (Test-Path $StatePath)) "Unsafe cleanup for $fault"
    }

    Reset-MockState
    $env:CONFIRM_SUBSCRIPTION_SCOPE = 'ENABLE-DEFENDER-FOR-CONTAINERS'
    & $DeployScript -SkipSentinel *> $null
    $global:AksMockPricingProperties = New-MockPricingProperties -Configured $false
    $global:AksMockCleanupFault = 'pricing-drift'
    $blocked = $false
    try { & $DeployScript -Destroy -Confirm:$false *> $null } catch { $blocked = $_.Exception.Message -match 'pricing changed during deletion' }
    Assert-Condition ($blocked -and (Test-Path $StatePath)) 'Already-restored pricing was not rechecked after deletion.'

    Reset-MockState
    $env:CONFIRM_SUBSCRIPTION_SCOPE = 'ENABLE-DEFENDER-FOR-CONTAINERS'
    & $DeployScript -SkipSentinel *> $null
    $global:AksMockGroupDeleteShouldFail = $true
    $cleanupFailure = $null
    try { & $DeployScript -Destroy -Confirm:$false *> $null } catch { $cleanupFailure = $_ }
    Assert-Condition ($null -ne $cleanupFailure) 'Failed group deletion was not surfaced.'
    Assert-Condition $global:AksMockResourceGroupExists 'Failed deletion unexpectedly removed the group.'
    Assert-Condition ($global:AksMockPricingProperties.pricingTier -eq 'Standard') 'Failed deletion downgraded the still-running cluster shared protection.'
    Assert-Condition (Test-Path -LiteralPath $StatePath) 'Failed deletion discarded retry provenance.'
    $global:AksMockGroupDeleteShouldFail = $false
    $global:AksMockPricingPutShouldFail = $true
    $cleanupFailure = $null
    try { & $DeployScript -Destroy -Confirm:$false *> $null } catch { $cleanupFailure = $_ }
    Assert-Condition ($null -ne $cleanupFailure -and -not $global:AksMockResourceGroupExists) 'Pricing restore failure did not occur after deletion.'
    Assert-Condition (Test-Path -LiteralPath $StatePath) 'Pricing restore failure discarded retry provenance.'
    $global:AksMockGroupExistsShouldFail = $true
    $beforeFailedLookup = $global:AksMockMutationCalls.Count
    $lookupFailure = $null
    try { & $DeployScript -Destroy -Confirm:$false *> $null } catch { $lookupFailure = $_ }
    Assert-Condition ($null -ne $lookupFailure -and $global:AksMockMutationCalls.Count -eq $beforeFailedLookup) 'Lookup failure was treated as absence and allowed pricing mutation.'
    $global:AksMockGroupExistsShouldFail = $false
    $global:AksMockPricingPutShouldFail = $false
    & $DeployScript -Destroy -Confirm:$false *> $null
    Assert-Condition ($global:AksMockPricingProperties.pricingTier -eq 'Free' -and -not (Test-Path -LiteralPath $StatePath)) 'Retry failed to restore shared pricing and finish cleanup.'

    Reset-MockState -PricingConfigured $true
    $global:AksMockResourceGroupExists = $true
    $global:AksMockOwnerToken = 'foreign-owner'
    $global:AksMockPolicyTemplateExists = $true
    $foreignGroupError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $foreignGroupError = $_ }
    Assert-Condition ($foreignGroupError.Exception.Message -match 'without this lab.s ownership manifest') 'Foreign resource group was not refused.'
    Assert-Condition ($global:AksMockMutationCalls.Count -eq 0) 'Foreign ownership allowed cloud or CRD mutation.'
    Assert-Condition $global:AksMockPolicyTemplateExists 'Foreign cluster CRD was removed.'

    Reset-MockState
    $env:CONFIRM_SUBSCRIPTION_SCOPE = 'ENABLE-DEFENDER-FOR-CONTAINERS'
    $global:AksMockHelmShouldFail = $true
    $helmError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $helmError = $_ }
    Assert-Condition ($helmError.Exception.Message -match 'prior Defender profile') 'Forced Helm failure did not surface rollback.'
    Assert-Condition ([string]$global:AksMockPricingProperties.pricingTier -eq 'Free') 'Deployment failure did not restore prior shared pricing.'
    Assert-Condition (-not (Test-Path -LiteralPath $global:AksMockValuesFilePath)) 'Secret values file survived failure.'

    Reset-MockState -PricingConfigured $true
    $global:AksMockPodsReady = $false
    $readinessError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $readinessError = $_ }
    Assert-Condition ($readinessError.Exception.Message -match 'Running/Ready') 'Unready sensor pods did not fail deployment.'

    Reset-MockState -PricingConfigured $true
    $global:AksMockRulePageTwo = $true
    $collision = $null
    try { & $DeployScript *> $null } catch { $collision = $_ }
    Assert-Condition ($collision.Exception.Message -match 'another rule already uses' -and -not ($global:AksMockMutationCalls -match 'alertRules|workbooks|dataConnectors')) 'Page two name collision allowed Sentinel writes.'

    Reset-MockState -PricingConfigured $true
    $sentinelOutput = & $DeployScript 6>&1 | Out-String
    $sentinelMutations = @($global:AksMockMutationCalls | Where-Object { $_ -match 'alertRules/.+--body' })
    Assert-Condition ($sentinelMutations.Count -eq 3) "Expected three rule writes, found $($sentinelMutations.Count)."
    Assert-Condition ($sentinelOutput -match '3 disabled owned analytics rules') 'Default rule state was not reported as disabled.'
    foreach ($stored in $global:AksMockRules.Values) {
        $properties = $stored.properties
        $grouping = $properties.incidentConfiguration.groupingConfiguration
        Assert-Condition ($properties.queryFrequency -ceq 'PT5M' -and $properties.query -match 'ingestion_time\(\) > ago\(10m\)' -and
            $properties.query -match 'arg_max\(TimeGenerated, \*\) by ResourceId, SourceEventId') 'Missing overlap or per-event deduplication.'
        Assert-Condition ($properties.query -notmatch 'where Namespace in' -and $properties.query -notmatch 'where isnotempty\(Namespace\)') 'Namespaces were silently excluded.'
        Assert-Condition ($properties.eventGroupingSettings.aggregationKind -ceq 'AlertPerResult' -and
            $properties.incidentConfiguration.createIncident -and $grouping.enabled -and
            $grouping.matchingMethod -ceq 'Selected' -and $grouping.lookbackDuration -eq 'PT15M' -and
            $grouping.groupByEntities[0] -ceq 'AzureResource' -and
            $grouping.groupByCustomDetails[0] -ceq 'SourceEventId' -and
            $properties.customDetails.SourceEventId -ceq 'SourceEventId') 'Missing incident grouping.'
        $schema = @('AzureResource.ResourceId=ResourceId')
        if ($properties.query -match '^AzureDiagnostics') {
            $schema += @('IP.Address=SourceIP','Account.Name=AccountName','Account.UPNSuffix=AccountSuffix')
        }
        $mapped = @(foreach ($mapping in $properties.entityMappings) {
            foreach ($field in $mapping.fieldMappings) {
                "$($mapping.entityType).$($field.identifier)=$($field.columnName)"
            }
        })
        Assert-Condition (($mapped -join ',') -ceq ($schema -join ',')) 'Wrong Sentinel entity identifiers or source columns.'
        $columns = (($properties.query -split '\| project ')[-1] -split ',') | ForEach-Object { $_.Trim() }
        foreach ($column in @($properties.entityMappings.fieldMappings.columnName) + @('SourceEventId')) {
            Assert-Condition ($column -cin $columns) 'Mapping references a missing query column.'
        }
    }
    $manualUrl = @($global:AksMockRules.Keys)[0]
    $global:AksMockRules[$manualUrl].properties.enabled = $true
    & $DeployScript *> $null
    Assert-Condition ($global:AksMockRules[$manualUrl].properties.enabled -and
        @($global:AksMockRules.Values | Where-Object { $_.properties.enabled }).Count -eq 1) 'Rerun changed manually selected rule activation.'
    & $DeployScript -EnableSentinelRules *> $null
    Assert-Condition (@($global:AksMockRules.Values | Where-Object { $_.properties.enabled }).Count -eq 3) 'Explicit activation was lost.'
    $global:AksMockRuleDrift = $true
    $global:AksMockRuleReads = 0
    $drift = $null
    try { & $DeployScript *> $null } catch { $drift = $_ }
    Assert-Condition ($drift.Exception.Message -match 'changed during confirmation') 'A concurrent activation change was overwritten.'
    $global:AksMockRuleDrift = $false
    Assert-Condition (($global:AksMockMutationCalls -join "`n") -match 'workbooks/.+--method PUT|--method PUT.+workbooks/') 'Owned workbook was not written.'

    $legacyState = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    $global:AksMockLegacyGatedRuleId = '22222222-2222-2222-2222-222222222222'
    $global:AksMockLegacyGatedRuleExists = $true
    $legacyState.sentinelRules = @($legacyState.sentinelRules) + @(
        [pscustomobject]@{ slug = 'gated-deployment-block'; id = $global:AksMockLegacyGatedRuleId }
    )
    $legacyState | ConvertTo-Json -Depth 40 | Set-Content -LiteralPath $StatePath -Encoding utf8NoBOM
    $beforeMigrationCallCount = $global:AksMockMutationCalls.Count
    $migrationOutput = & $DeployScript 6>&1 | Out-String
    $migrationCalls = @($global:AksMockMutationCalls | Select-Object -Skip $beforeMigrationCallCount)
    Assert-Condition (($migrationCalls -join "`n") -match "--method DELETE.+alertRules/$global:AksMockLegacyGatedRuleId") 'Manifest-owned legacy gated rule was not deleted.'
    Assert-Condition ($migrationOutput -match 'Deprecated gated-deployment Sentinel rule: Removed') 'Legacy-rule migration was not reported.'
    $migratedState = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    Assert-Condition (@($migratedState.sentinelRules | Where-Object slug -eq 'gated-deployment-block').Count -eq 0) 'Legacy rule remained in the ownership manifest.'

    Reset-MockState -PricingConfigured $true
    $global:AksMockRulePutShouldFail = $true
    $ruleError = $null
    try { & $DeployScript *> $null } catch { $ruleError = $_ }
    Assert-Condition ($ruleError.Exception.Message -match 'Sentinel rule deployment') 'Rule PUT failure was not fatal.'

    Reset-MockState -PricingConfigured $true
    $global:AksMockForeignWorkbook = $true
    $collisionError = $null
    try { & $DeployScript *> $null } catch { $collisionError = $_ }
    Assert-Condition ($collisionError.Exception.Message -match 'Refusing to overwrite workbook|another resource already uses') 'Foreign workbook collision was not rejected.'
    $postCollisionSentinelWrites = @($global:AksMockMutationCalls | Where-Object { $_ -match 'dataConnectors|alertRules|workbooks' -and $_ -match '--method PUT' })
    Assert-Condition ($postCollisionSentinelWrites.Count -eq 0) 'Workbook collision allowed a partial Sentinel write.'

    # Defender Helm chart version: default, explicit choice, owned reruns, and
    # versions the registry does not serve.
    $chartLookup = 'helm show chart oci://mcr.microsoft.com/azuredefender/microsoft-defender-for-containers --version'
    $sensorMutation = '^(az aks update|az tag update|kubectl delete|helm upgrade)'

    Reset-MockState -PricingConfigured $true
    $defaultChartOutput = & $DeployScript -SkipSentinel 6>&1 | Out-String
    $helmUpgrades = @($global:AksMockMutationCalls | Where-Object { $_ -like 'helm upgrade *' })
    Assert-Condition ($helmUpgrades.Count -eq 1 -and $helmUpgrades[0] -match " --version $([regex]::Escape($defaultChartVersion)) ") 'First deployment did not install the documented default chart version.'
    $lookupIndex = $global:AksMockExternalCalls.IndexOf("$chartLookup $defaultChartVersion")
    $firstMutationIndex = $global:AksMockExternalCalls.IndexOf($global:AksMockMutationCalls[0])
    Assert-Condition ($lookupIndex -ge 0 -and $lookupIndex -lt $firstMutationIndex) 'The default chart version was not confirmed with the registry before the first mutation.'
    Assert-Condition (@($global:AksMockExternalCalls | Where-Object { $_ -like "$chartLookup *" }).Count -eq 1) 'A confirmed chart version was looked up again.'
    Assert-Condition ($defaultChartOutput -match "Helm chart $([regex]::Escape($defaultChartVersion)) \(anti-malware collector enabled\)") 'Summary did not report the deployed chart version.'

    Reset-MockState -PricingConfigured $true
    & $DeployScript -SkipSentinel -DefenderHelmChartVersion $olderChartVersion *> $null
    Assert-Condition ($global:AksMockInstalledChartVersion -eq $olderChartVersion) 'An explicit chart version was not installed.'
    $keptChartOutput = & $DeployScript -SkipSentinel 6>&1 | Out-String
    Assert-Condition ($global:AksMockInstalledChartVersion -eq $olderChartVersion -and $keptChartOutput -match "keeping the installed $([regex]::Escape($olderChartVersion))") 'A rerun without the parameter replaced the installed chart version with the script default.'
    Assert-Condition ($keptChartOutput -match "Helm chart $([regex]::Escape($olderChartVersion)) \(anti-malware collector enabled\)") 'Rerun summary did not report the kept chart version.'
    $movedChartOutput = & $DeployScript -SkipSentinel -DefenderHelmChartVersion $defaultChartVersion 6>&1 | Out-String
    Assert-Condition ($global:AksMockInstalledChartVersion -eq $defaultChartVersion -and $movedChartOutput -match "from $([regex]::Escape($olderChartVersion)) to the requested $([regex]::Escape($defaultChartVersion))") 'An explicit chart version on an owned rerun did not move the release.'

    # 0.11.7 is in Microsoft's sensor changelog but was never a chart tag.
    Reset-MockState
    $env:CONFIRM_SUBSCRIPTION_SCOPE = 'ENABLE-DEFENDER-FOR-CONTAINERS'
    $chartError = $null
    try { & $DeployScript -SkipSentinel -DefenderHelmChartVersion '0.11.7' *> $null } catch { $chartError = $_ }
    Assert-Condition ($chartError.Exception.Message -match "version '0\.11\.7' could not be read") 'A chart version the registry does not serve was not refused.'
    Assert-Condition ($global:AksMockMutationCalls.Count -eq 0 -and -not (Test-Path -LiteralPath $StatePath)) 'An unpublished chart version allowed a mutation or wrote a manifest.'

    Reset-MockState -PricingConfigured $true
    & $DeployScript -SkipSentinel *> $null
    $beforeRefusedChart = $global:AksMockMutationCalls.Count
    $chartError = $null
    try { & $DeployScript -SkipSentinel -DefenderHelmChartVersion '0.11.6' *> $null } catch { $chartError = $_ }
    Assert-Condition ($chartError.Exception.Message -match "version '0\.11\.6' could not be read" -and $global:AksMockMutationCalls.Count -eq $beforeRefusedChart) 'An unpublished chart version changed an owned deployment.'
    # The publisher withdraws the installed version: the rerun must stop before
    # it touches the managed profile, the exclusion tag, or the release.
    $global:AksMockPublishedChartVersions = @($global:AksMockPublishedChartVersions | Where-Object { $_ -ne $defaultChartVersion })
    $chartError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $chartError = $_ }
    $withdrawnChartCalls = @($global:AksMockMutationCalls | Select-Object -Skip $beforeRefusedChart)
    Assert-Condition ($chartError.Exception.Message -match "version '$([regex]::Escape($defaultChartVersion))' could not be read") 'A withdrawn installed chart version was not refused.'
    Assert-Condition (@($withdrawnChartCalls | Where-Object { $_ -match $sensorMutation }).Count -eq 0 -and $global:AksMockInstalledChartVersion -eq $defaultChartVersion) 'A withdrawn installed chart version still changed the sensor.'

    Reset-MockState -PricingConfigured $true
    & $DeployScript -SkipSentinel *> $null
    $global:AksMockInstalledChartVersion = 'sensor-unreadable build'
    $beforeUnreadableChart = $global:AksMockMutationCalls.Count
    $chartError = $null
    try { & $DeployScript -SkipSentinel *> $null } catch { $chartError = $_ }
    $unreadableChartCalls = @($global:AksMockMutationCalls | Select-Object -Skip $beforeUnreadableChart)
    Assert-Condition ($chartError.Exception.Message -match 'recognizable chart version' -and @($unreadableChartCalls | Where-Object { $_ -match $sensorMutation }).Count -eq 0) 'An unreadable installed chart version was replaced without an explicit choice.'
    & $DeployScript -SkipSentinel -DefenderHelmChartVersion '0.11.8' *> $null
    Assert-Condition ($global:AksMockInstalledChartVersion -eq '0.11.8') 'An explicit chart version did not resolve an unreadable installed version.'

    foreach ($badChartVersion in @('', 'latest', '0.11', 'v0.11.9', '^0.11.0', '>=0.11.5', '0.11.9+build', '0.11.9 --devel', '--devel')) {
        Reset-MockState -PricingConfigured $true
        $chartError = $null
        try { & $DeployScript -SkipSentinel -DefenderHelmChartVersion $badChartVersion *> $null } catch { $chartError = $_ }
        Assert-Condition ($null -ne $chartError -and $global:AksMockExternalCalls.Count -eq 0) "Malformed chart version reached an external command: '$badChartVersion'"
    }

    Reset-MockState
    $chartPreview = & $DeployScript -WhatIf -SkipSentinel 6>&1 | Out-String
    Assert-Condition ($chartPreview -match "Chart version: $([regex]::Escape($defaultChartVersion)) \(script default\)") 'Preview did not name the default chart version.'
    $chartPreview = & $DeployScript -WhatIf -SkipSentinel -DefenderHelmChartVersion '0.11.8' 6>&1 | Out-String
    Assert-Condition ($chartPreview -match 'Chart version: 0\.11\.8 \(requested with -DefenderHelmChartVersion\)') 'Preview did not name the requested chart version.'
    Assert-Condition ($global:AksMockMutationCalls.Count -eq 0 -and @($global:AksMockExternalCalls | Where-Object { $_ -like 'helm *' }).Count -eq 0) 'Preview mutated state or contacted the chart registry.'

    # Replace only the selected confirmation expression in the temporary
    # script. A declined prerequisite must end this deployment immediately.
    foreach ($case in @(
        @{ request='$PSCmdlet.ShouldProcess("Subscription", "Enable Defender for Containers")'; failure='Pricing update declined'; later='helm upgrade|rest --method PUT' },
        @{ request='$PSCmdlet.ShouldProcess($rule.name, ''Create or update exact owned Sentinel analytics rule'')'; failure='Sentinel rule update declined'; later='rest --method PUT .*?/(alertRules|workbooks)/' }
    )) {
        Reset-MockState -PricingConfigured:($case.failure -match 'Sentinel')
        $env:CONFIRM_SUBSCRIPTION_SCOPE = 'ENABLE-DEFENDER-FOR-CONTAINERS'
        Assert-Condition ($deploySource.Contains($case.request)) 'Missing confirmation expression.'
        $declinedScript = Join-Path $Root 'scripts/Declined.ps1'
        Set-Content -LiteralPath $declinedScript -Value $deploySource.Replace($case.request, '$false')
        $reason = $null
        try { & $declinedScript *> $null }
        catch { $reason = $_.Exception.Message }
        Assert-Condition ($reason -match $case.failure -and (Test-Path -LiteralPath $StatePath)) 'A declined action did not preserve an incomplete result.'
        Assert-Condition (-not ($global:AksMockMutationCalls -match $case.later)) 'A declined action allowed subsequent changes.'
    }
    # Without -Confirm:$false cleanup must stop at its question, and only a yes
    # may delete. Each child process gets its answers as lines on standard input:
    # none at all is a closed input, and one empty line is Enter alone. With
    # -Confirm PowerShell asks its own questions after the lab's. Six lines of y
    # are more than it asks here.
    foreach ($case in @(
        @{ name = 'NoTerminal'; answers = @() },
        @{ name = 'EmptyAnswer'; answers = @('') },
        @{ name = 'ClosedInput'; answers = @() },
        @{ name = 'Yes'; answers = @('y') },
        @{ name = 'ConfirmEmptyAnswer'; answers = @('') },
        @{ name = 'ConfirmYes'; answers = @('y') * 6 }
    )) {
        $hostArguments = @('-NoProfile')
        if ($case.name -eq 'NoTerminal') { $hostArguments += '-NonInteractive' }
        $asked = $case.answers | & (Get-Process -Id $PID).Path @hostArguments -File $PSCommandPath -QuestionCase $case.name 2>&1 | Out-String
        Assert-Condition ($asked -match "PASS: cleanup question, case $($case.name)\.") "Cleanup question, case $($case.name): $asked"
    }
    Write-Host 'PASS: ownership, cleanup question, pricing rollback, readiness, chart-version selection, and Sentinel fail-closed tests passed.' -ForegroundColor Green
}
finally {
    # Restore the caller's native status after the Azure and Helm mocks.
    $global:LASTEXITCODE = $originalExitCode
    Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
    if ($null -eq $OriginalSubscriptionConfirmation) { Remove-Item Env:\CONFIRM_SUBSCRIPTION_SCOPE -ErrorAction SilentlyContinue }
    else { $env:CONFIRM_SUBSCRIPTION_SCOPE = $OriginalSubscriptionConfirmation }
    foreach ($name in @('az', 'kubectl', 'kubelogin', 'helm', 'Start-Sleep')) { Remove-Item "Function:\global:$name" -ErrorAction SilentlyContinue }
    foreach ($name in @(Get-Variable -Scope Global -Name 'AksMock*' -ErrorAction SilentlyContinue).Name) {
        Remove-Variable -Scope Global -Name $name -ErrorAction SilentlyContinue
    }
    if ($fixture.Parent.FullName -eq ([IO.DirectoryInfo][IO.Path]::GetTempPath()).FullName.TrimEnd([IO.Path]::DirectorySeparatorChar) -and
        $fixture.Name.StartsWith('aks-mocked-')) {
        Remove-Item -LiteralPath $fixture.FullName -Recurse -Force
    }
}
