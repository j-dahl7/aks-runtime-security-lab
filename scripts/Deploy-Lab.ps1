#Requires -Version 7.6

<#
.SYNOPSIS
    Deploys the AKS Runtime Security Lab.

.DESCRIPTION
    Deploys a complete AKS runtime security lab with Defender for Containers:
    1. AKS cluster via Bicep (no Defender security profile)
    2. Defender for Containers plan enablement (with AntiMalware extension)
    3. Defender sensor via Helm chart (version from -DefenderHelmChartVersion,
       default 0.11.9, with anti-malware collector)
    4. Sentinel analytics rules (3 scheduled rules, disabled unless explicitly enabled)
    5. Sentinel workbook (Container Runtime Security Dashboard)

    NOTE: Binary drift policy must be configured manually in the Azure portal
    (Defender for Cloud > Environment Settings > Containers drift policy).
    The default is "Ignore drift detection" — there is no REST API for this.

.PARAMETER Location
    Azure region for all resources. Default: eastus.

.PARAMETER ProjectName
    Project name used for resource naming. Default: aks-runtime-lab.

.PARAMETER SkipSentinel
    Skip deploying Sentinel analytics rules and workbook.

.PARAMETER PreparePrivateAccess
    Create private AKS infrastructure and its ownership receipt, then pause for
    private routing, DNS and separately approved operator access. No permission
    grants, Defender pricing changes or Kubernetes operations run in this phase.

.PARAMETER KubernetesVersion
    Exact GA patch version for a new cluster. When omitted, resolve the region's
    default GA patch and record it. Owned reruns retain the recorded version.

.PARAMETER DefenderHelmChartVersion
    Published tag of the Defender for Containers Helm chart, such as 0.11.9.
    When omitted, a first deployment installs the script default (0.11.9) and a
    rerun keeps the chart version of the existing defender-k8s release. Pass a
    version on a rerun to move that release to it. The registry must serve the
    tag: Microsoft's sensor changelog also lists versions that were never
    published as chart tags. A real deployment checks the tag before it changes
    the sensor; -WhatIf does not contact the registry.

.PARAMETER EnableSentinelRules
    Enable the three Sentinel analytics rules after query and telemetry review.
    Without this switch, new rules start disabled and existing rules retain their enabled state.

.PARAMETER Destroy
    Tear down the lab (delete resource group). The script lists what it found and
    asks before it deletes. Enter alone means No. For an unattended run, read the
    -WhatIf preview first and add -Confirm:$false.

.PARAMETER WhatIf
    Preview all changes without deploying.

.EXAMPLE
    ./Deploy-Lab.ps1 -Location "eastus" -PreparePrivateAccess
    Stage the private cluster before arranging operator access.

.EXAMPLE
    ./Deploy-Lab.ps1 -Location "eastus" -SkipSentinel
    Deploy infrastructure only, skip Sentinel rules.

.EXAMPLE
    ./Deploy-Lab.ps1 -Location "eastus" -DefenderHelmChartVersion 0.11.5
    Deploy with chart 0.11.5 instead of the script default.

.EXAMPLE
    ./Deploy-Lab.ps1 -Destroy
    Tear down the lab.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [string]$Location = 'eastus',

    [Parameter()]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,18}[a-z0-9]$')]
    [string]$ProjectName = 'aks-runtime-lab',

    [switch]$PreparePrivateAccess,

    [ValidatePattern('^1\.[0-9]+\.[0-9]+$')]
    [string]$KubernetesVersion,

    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$')]
    [string]$DefenderHelmChartVersion,

    [Parameter()]
    [switch]$SkipSentinel,

    [Parameter()]
    [switch]$EnableSentinelRules,

    [Parameter()]
    [switch]$Destroy
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LabRoot = Split-Path -Parent $ScriptDir
. (Join-Path $ScriptDir 'Cluster-Identity.ps1')
$ResourceGroup = "$ProjectName-rg"
$WorkspaceName = "$ProjectName-law"
$DefenderPolicyDefinitionId = '64def556-fbad-4622-930e-72d1d5589bf5'
$DefenderHelmReleaseName = 'defender-k8s'
$DefenderHelmChart = 'oci://mcr.microsoft.com/azuredefender/microsoft-defender-for-containers'
$DefenderHelmChartName = 'microsoft-defender-for-containers'
# Installed only when -DefenderHelmChartVersion is omitted and no release exists.
# Chosen on November 13, 2026 from Microsoft's sensor changelog and the
# registry's published tags; this lab has not deployed it (see the README).
$DefenderHelmChartDefaultVersion = '0.11.9'
# Same grammar as the -DefenderHelmChartVersion ValidatePattern above.
$DefenderHelmChartVersionPattern = '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'
$DefenderExclusionTag = 'ms_defender_e2e_discovery_exclude'
$OwnershipTagName = 'nlzt-owner'
$StatePath = Join-Path $LabRoot ".aks-runtime-lab-state-$ProjectName.json"
$PricingApiVersion = '2024-01-01'
$script:PricingRollbackContext = $null

function Assert-LastExitCode {
    param(
        [Parameter(Mandatory)]
        [string]$Action
    )

    if ($LASTEXITCODE -ne 0) {
        throw "$Action failed with exit code $LASTEXITCODE."
    }
}

function Invoke-AzJson {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [switch]$NotFoundIsNull,
        [switch]$RequireArray
    )

    $command = Get-Command az -ErrorAction Stop
    if ($command.CommandType -in @('Function', 'Filter')) {
        # Preserve the offline harness contract while keeping its error stream
        # separate from JSON, just like the native-process path below.
        $errors = [System.Collections.Generic.List[string]]::new()
        $output = @(& az @Arguments 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) { $errors.Add([string]$_) }
            else { $_ }
        })
        $exitCode = $LASTEXITCODE
        $stderr = $errors -join "`n"
        $text = ($output | Out-String).Trim()
    }
    else {
        $start = [System.Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $command.Source
        if ([System.IO.Path]::GetExtension($start.FileName) -in @('.cmd', '.bat')) {
            # The Windows MSI wrapper expands %* through cmd.exe. Invoke its
            # bundled Python directly so URLs/JSON remain individual arguments.
            $python = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $command.Source) '../python.exe'))
            if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
                throw 'The Azure CLI batch wrapper has no adjacent bundled python.exe; use a supported native Azure CLI installation.'
            }
            $start.FileName = $python
            foreach ($argument in @('-IBm', 'azure.cli')) { $start.ArgumentList.Add($argument) }
        }
        foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::new()
        $process.StartInfo = $start
        try {
            if (-not $process.Start()) { throw 'Could not start Azure CLI.' }
            $stdoutTask = $process.StandardOutput.ReadToEndAsync()
            $stderrTask = $process.StandardError.ReadToEndAsync()
            $process.WaitForExit()
            $text = $stdoutTask.GetAwaiter().GetResult().Trim()
            $stderr = $stderrTask.GetAwaiter().GetResult().Trim()
            $exitCode = $process.ExitCode
        }
        finally { $process.Dispose() }
    }
    if ($exitCode -ne 0) {
        $errorText = "$stderr`n$text"
        $providerCode = $null
        $isNotFound = $false
        if ($errorText -match '(?im)^\s*(?:ERROR:\s*)?\(([A-Za-z][A-Za-z0-9_.]{0,79})\)') {
            $providerCode = $Matches[1]
            $isNotFound = $providerCode -in @('ResourceGroupNotFound', 'ResourceNotFound', 'Request_ResourceNotFound')
        }
        elseif ($errorText.Trim() -match '^(?s)(?:ERROR:\s*)?(?<reason>Bad Request|Unauthorized|Forbidden|Not Found|Conflict|Too Many Requests|Internal Server Error|Service Unavailable|Gateway Timeout)\((?<body>\{.*\})\)$') {
            # az rest wraps the structured provider body in its HTTP reason.
            # Require both the 404 reason and a known absence code; do not
            # search arbitrary message text/identifiers for the digits 404.
            $reason = $Matches.reason
            $bodyText = $Matches.body
            try {
                $candidateCode = [string](($bodyText | ConvertFrom-Json -ErrorAction Stop).error.code)
                if ($candidateCode -match '^[A-Za-z][A-Za-z0-9_.]{0,79}$') { $providerCode = $candidateCode }
                $isNotFound = $reason -eq 'Not Found' -and $providerCode -in @('ResourceGroupNotFound', 'ResourceNotFound', 'Request_ResourceNotFound')
            }
            catch { $isNotFound = $false }
        }
        if ($NotFoundIsNull -and $isNotFound) { return $null }
        # Callers may handle this error without exposing a response body or an
        # argument containing credentials in a terminal/transcript.
        $errorCode = if ($providerCode) { " ($providerCode)" } else { '' }
        throw "Azure CLI command failed with exit code $exitCode$errorCode."
    }
    if ($RequireArray) {
        if (-not $text) { throw 'Resource inventory is missing.' }
        $rows = ConvertFrom-Json -InputObject $text -NoEnumerate
        if ($rows -isnot [array]) { throw 'Expected a resource inventory array.' }
        return ,$rows
    }
    if (-not $text) { return $null }
    return $text | ConvertFrom-Json
}

function Invoke-AzPutJson {
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$Body,
        [Parameter(Mandatory)][string]$Action
    )

    # On Windows, az is a batch file: cmd.exe cuts a multi-line body at the first line break.
    $bodyFile = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($bodyFile, $Body, [System.Text.UTF8Encoding]::new($false))
        return Invoke-AzJson -Arguments @('rest', '--method', 'PUT', '--url', $Url, '--body', "@$bodyFile",
            '--headers', 'Content-Type=application/json', '--only-show-errors', '--output', 'json')
    }
    catch { throw "$Action failed. $($_.Exception.Message)" }
    finally { Remove-Item -LiteralPath $bodyFile -Force -ErrorAction SilentlyContinue }
}

function Get-LabResourceGroup {
    $exists = Invoke-AzJson -Arguments @('group', 'exists', '--name', $ResourceGroup, '--subscription', $subscriptionId, '--output', 'json')
    if ($exists -isnot [bool]) { throw 'Azure did not return a boolean resource-group existence result.' }
    if (-not $exists) { return $null }
    $group = Invoke-AzJson -Arguments @('group', 'show', '--name', $ResourceGroup, '--subscription', $subscriptionId, '--output', 'json')
    if (-not $group -or $group.id -ne $resourceGroupId) { throw 'Resource-group lookup did not return the expected resource ID.' }
    return $group
}

function Get-CheckedCleanupInventory {
    $group = Get-LabResourceGroup
    if (-not $group -or $group.tags.$OwnershipTagName -cne $state.ownerToken -or
        $group.tags.purpose -cne 'aks-runtime-security-demo' -or $group.tags.project -cne $ProjectName) {
        throw 'Group ownership changed. Preserve the manifest and reconcile manually.'
    }
    $cluster = Invoke-AzJson -Arguments @('aks', 'show', '--resource-group', $ResourceGroup,
        '--name', $ProjectName, '--subscription', $subscriptionId, '--output', 'json')
    Assert-LiveCluster -State $state -Cluster $cluster -AllowLegacyCleanup
    if ($cluster.nodeResourceGroup -ine $state.runtimeProof.nodeResourceGroup) {
        throw 'Managed node group relationship changed. Manual review required.'
    }
    $nodeGroupId = "/subscriptions/$subscriptionId/resourceGroups/$($state.runtimeProof.nodeResourceGroup)"
    $managed = Invoke-AzJson -Arguments @('group','show','--name',$state.runtimeProof.nodeResourceGroup,
        '--subscription',$subscriptionId,'--output','json')
    if ($managed.id -ine $nodeGroupId -or $managed.managedBy -ine $cluster.id) {
        throw 'Managed node group ownership is unverified. Manual review required.'
    }
    $required = @($cluster.id, $workspaceId,
        "$resourceGroupId/providers/Microsoft.OperationsManagement/solutions/ContainerInsights($WorkspaceName)")
    $workbookId = Get-StableGuid "$($state.ownerToken)|$workspaceId|workbook"
    # Sentinel onboarding installs this solution itself, without tags. Accept only its exact ID.
    $sentinelSolution = "$resourceGroupId/providers/Microsoft.OperationsManagement/solutions/SecurityInsights($WorkspaceName)"
    $allowed = $required + @("$resourceGroupId/providers/Microsoft.Insights/workbooks/$workbookId", $sentinelSolution)
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $resources = Invoke-AzJson -RequireArray -Arguments @('resource', 'list', '--resource-group', $ResourceGroup,
        '--subscription', $subscriptionId, '--output', 'json')
    foreach ($item in $resources) {
        $ownerTagValid = $item.id -ieq $sentinelSolution -or
            ($item.tags.$OwnershipTagName -is [string] -and $item.tags.$OwnershipTagName -ceq $state.ownerToken)
        if ($item.id -isnot [string] -or $item.id -notin $allowed -or -not $ownerTagValid -or -not $ids.Add($item.id)) {
            throw "Unexpected, duplicate or unowned resource in the group inventory: $($item.id). Manual review required."
        }
    }
    foreach ($id in $required) {
        if (-not $ids.Contains($id)) { throw 'Incomplete resource inventory. Manual review required.' }
    }
    # AKS removes this whole group with the cluster, and managedBy (checked above) binds it to the
    # recorded cluster. AKS labels only some of its resources with the cluster name: refuse a label
    # that names another cluster, and list every resource without a label for review.
    $nodes = Invoke-AzJson -RequireArray -Arguments @('resource','list','--resource-group',
        $state.runtimeProof.nodeResourceGroup,'--subscription',$subscriptionId,'--output','json')
    if ($nodes.Count -eq 0) { throw 'Empty managed node group inventory. Manual review required.' }
    foreach ($item in $nodes) {
        $clusterLabel = $item.tags.'aks-managed-cluster-name'
        $groupLabel = $item.tags.'aks-managed-cluster-rg'
        if ($item.id -isnot [string] -or -not $item.id.StartsWith("$nodeGroupId/providers/", [StringComparison]::OrdinalIgnoreCase) -or
            ($clusterLabel -and $clusterLabel -ine $ProjectName) -or
            ($groupLabel -and $groupLabel -ine $ResourceGroup) -or -not $ids.Add($item.id)) {
            throw "Unverified resource in the managed node group: $($item.id). Manual review required."
        }
        if (-not $clusterLabel -or -not $groupLabel) {
            Write-Host "  Review before confirming (no AKS cluster label): $($item.id)" -ForegroundColor Yellow
        }
    }
    return ($ids | Sort-Object) -join "`n"
}

function Read-LabState {
    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        return $null
    }
    try {
        return Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    }
    catch {
        throw "Ownership manifest is invalid JSON: $StatePath"
    }
}

function Write-LabState {
    param([Parameter(Mandatory)]$State)

    if (-not $PSCmdlet.ShouldProcess($StatePath, 'Write ownership and rollback manifest before cloud mutation')) {
        throw 'A durable ownership receipt is required before continuing.'
    }

    $temporary = "$StatePath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        $State | ConvertTo-Json -Depth 40 | Set-Content -LiteralPath $temporary -Encoding utf8NoBOM
        if ($IsWindows) {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            $acl = [System.Security.AccessControl.FileSecurity]::new()
            $acl.SetOwner($identity.User)
            $acl.SetAccessRuleProtection($true, $false)
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                $identity.User,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $null = $acl.AddAccessRule($rule)
            [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]::new($temporary), $acl)
        }
        else {
            [System.IO.File]::SetUnixFileMode(
                $temporary,
                [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
            )
        }
        Move-Item -LiteralPath $temporary -Destination $StatePath -Force
    }
    finally {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    }
}

function Assert-LabStateContext {
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ExpectedResourceGroupId
    )

    if ($State.version -ne 1 -or -not $State.ownerToken) {
        throw 'Ownership manifest has an unsupported version or no owner token.'
    }
    if ($State.subscriptionId -ne $SubscriptionId -or $State.resourceGroupId -ne $ExpectedResourceGroupId) {
        throw 'Ownership manifest belongs to a different subscription or resource group.'
    }
}

function Get-StableGuid {
    param([Parameter(Mandatory)][string]$Value)
    $bytes = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes($Value)
    )[0..15]
    return ([guid]::new([byte[]]$bytes)).ToString()
}

function ConvertTo-CanonicalValue {
    param($Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $result = [ordered]@{}
        foreach ($key in @($Value.Keys | Sort-Object)) {
            $result[[string]$key] = ConvertTo-CanonicalValue $Value[$key]
        }
        return $result
    }
    if ($Value -is [pscustomobject]) {
        $result = [ordered]@{}
        foreach ($property in @($Value.PSObject.Properties | Sort-Object Name)) {
            $result[$property.Name] = ConvertTo-CanonicalValue $property.Value
        }
        return $result
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @($Value | ForEach-Object { ConvertTo-CanonicalValue $_ })
        if ($items.Count -gt 0 -and @($items | Where-Object {
            $_ -isnot [System.Collections.IDictionary] -or -not $_.Contains('name')
        }).Count -eq 0) {
            $items = @($items | Sort-Object { [string]$_['name'] })
        }
        return ,$items
    }
    return $Value
}

function Get-WritablePricingProperties {
    param([Parameter(Mandatory)]$Properties)

    $writable = @('pricingTier', 'subPlan', 'enforce', 'extensions', 'securityOperatorResourceId')
    $readOnly = @('enablementTime', 'freeTrialRemainingTime', 'inherited', 'inheritedFrom', 'resourcesCoverageStatus', 'deprecated', 'replacedBy')
    $unknown = @($Properties.PSObject.Properties.Name | Where-Object { $_ -notin $writable -and $_ -notin $readOnly })
    if ($unknown.Count -gt 0) {
        throw "Defender pricing contains unrecognized properties that this lab will not risk dropping: $($unknown -join ', ')"
    }

    $result = [ordered]@{}
    foreach ($name in $writable) {
        $property = $Properties.PSObject.Properties[$name]
        if ($property -and $null -ne $property.Value) {
            if ($name -ne 'extensions') {
                $result[$name] = $property.Value
                continue
            }
            $extensions = @($property.Value | Where-Object { $null -ne $_ } | ForEach-Object {
                $extension = $_
                $unknownExtension = @($extension.PSObject.Properties.Name | Where-Object {
                    $_ -notin @('name', 'isEnabled', 'additionalExtensionProperties', 'operationStatus')
                })
                if ($unknownExtension.Count -or -not $extension.name -or [string]$extension.isEnabled -notmatch '^(?i:true|false)$') {
                    throw 'Defender pricing contains an invalid extension or unrecognized extension properties.'
                }
                # operationStatus is response-only. Never fingerprint it or
                # include it in a restore body. Empty collections normalize away.
                $copy = [ordered]@{ name = [string]$extension.name; isEnabled = if ([string]$extension.isEnabled -ieq 'true') { 'True' } else { 'False' } }
                if ($null -ne $extension.additionalExtensionProperties -and @($extension.additionalExtensionProperties.PSObject.Properties).Count) {
                    $copy.additionalExtensionProperties = $extension.additionalExtensionProperties
                }
                [pscustomobject]$copy
            })
            if (@($extensions | Group-Object name | Where-Object Count -gt 1).Count) {
                throw 'Defender pricing contains duplicate extensions.'
            }
            if ($extensions.Count) { $result.extensions = $extensions }
        }
    }
    if (-not $result.Contains('pricingTier')) {
        throw 'Defender pricing state did not contain pricingTier.'
    }
    return [pscustomobject]$result
}

function New-DesiredPricingProperties {
    param([Parameter(Mandatory)]$CurrentProperties)

    $desired = Get-WritablePricingProperties $CurrentProperties
    $desired.pricingTier = 'Standard'
    $extensions = @($desired.extensions | Where-Object { $null -ne $_ })
    $duplicateNames = @($extensions | Group-Object name | Where-Object Count -gt 1)
    if ($duplicateNames.Count -gt 0) {
        throw "Defender pricing contains duplicate extensions: $($duplicateNames.Name -join ', ')"
    }

    $required = @(
        'ContainerSensor',
        'ContainerRegistriesVulnerabilityAssessments',
        'AgentlessDiscoveryForKubernetes',
        'ContainerIntegrityContribution'
    )
    $merged = [System.Collections.Generic.List[object]]::new()
    foreach ($extension in $extensions) {
        $copy = ($extension | ConvertTo-Json -Depth 20 | ConvertFrom-Json)
        if ($copy.name -in $required) {
            $copy.isEnabled = 'True'
            if ($copy.name -eq 'ContainerSensor') {
                if (-not $copy.additionalExtensionProperties) {
                    $copy | Add-Member -MemberType NoteProperty -Name additionalExtensionProperties -Value ([pscustomobject]@{})
                }
                foreach ($setting in @('AntiMalwareEnabled', 'SecurityGatingEnabled')) {
                    $existing = $copy.additionalExtensionProperties.PSObject.Properties[$setting]
                    if ($existing) { $existing.Value = 'True' }
                    else { $copy.additionalExtensionProperties | Add-Member -MemberType NoteProperty -Name $setting -Value 'True' }
                }
            }
        }
        $merged.Add($copy)
    }

    foreach ($name in $required) {
        if (-not ($merged | Where-Object name -eq $name)) {
            if ($name -eq 'ContainerSensor') {
                $merged.Add([pscustomobject][ordered]@{
                    name = $name
                    isEnabled = 'True'
                    additionalExtensionProperties = [pscustomobject][ordered]@{
                        AntiMalwareEnabled = 'True'
                        SecurityGatingEnabled = 'True'
                    }
                })
            }
            else {
                $merged.Add([pscustomobject][ordered]@{ name = $name; isEnabled = 'True' })
            }
        }
    }

    if ($desired.PSObject.Properties['extensions']) {
        $desired.extensions = @($merged)
    }
    else {
        $desired | Add-Member -MemberType NoteProperty -Name extensions -Value @($merged)
    }
    return $desired
}

function Get-PricingFingerprint {
    param([Parameter(Mandatory)]$Properties)
    $writable = Get-WritablePricingProperties $Properties
    $canonical = ConvertTo-CanonicalValue $writable
    return $canonical | ConvertTo-Json -Depth 30 -Compress
}

function Set-PricingProperties {
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)]$Properties,
        [Parameter(Mandatory)][string]$Action
    )
    $body = @{ properties = (Get-WritablePricingProperties $Properties) } | ConvertTo-Json -Depth 30 -Compress
    $bodyFile = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($bodyFile, $body, [System.Text.UTF8Encoding]::new($false))
        $response = Invoke-AzJson -Arguments @('rest', '--method', 'PUT', '--url', $Url, '--body', "@$bodyFile", '--headers', 'Content-Type=application/json', '--only-show-errors', '--output', 'json')
        if (-not $response.properties) { throw "$Action did not return the applied pricing properties; manifest retained." }
        return $response.properties
    }
    finally { Remove-Item -LiteralPath $bodyFile -Force -ErrorAction SilentlyContinue }
}

function Assert-DesiredPricingApplied {
    param([Parameter(Mandatory)]$Actual, [Parameter(Mandatory)]$Desired)
    $normalized = Get-WritablePricingProperties $Actual
    foreach ($property in $Desired.PSObject.Properties | Where-Object Name -ne 'extensions') {
        if ((ConvertTo-CanonicalValue $normalized.($property.Name) | ConvertTo-Json -Depth 30 -Compress) -cne
            (ConvertTo-CanonicalValue $property.Value | ConvertTo-Json -Depth 30 -Compress)) {
            throw "Defender pricing did not persist requested property '$($property.Name)'."
        }
    }
    foreach ($expected in @($Desired.extensions | Where-Object { $null -ne $_ })) {
        $actualExtension = @($normalized.extensions | Where-Object name -eq $expected.name)
        if ($actualExtension.Count -ne 1 -or
            (ConvertTo-CanonicalValue $actualExtension[0] | ConvertTo-Json -Depth 30 -Compress) -cne
            (ConvertTo-CanonicalValue $expected | ConvertTo-Json -Depth 30 -Compress)) {
            throw "Defender pricing did not persist requested extension '$($expected.name)'."
        }
        $raw = @($Actual.extensions | Where-Object name -eq $expected.name)[0]
        if ($raw.operationStatus -and $raw.operationStatus.code -ne 'Succeeded') {
            throw "Defender pricing extension '$($expected.name)' did not report successful application."
        }
    }
}

function Assert-PricingReceipt {
    param([Parameter(Mandatory)]$State)
    if ($State.pricingPhase -notin @('Unchanged','Applied','Restored') -or
        $State.pricingChanged -isnot [bool] -or
        $State.pricingChanged -ne ($State.pricingPhase -eq 'Applied') -or
        ($State.pricingChanged -and (-not $State.pricingApplied -or $State.pricingOwner -cne $State.ownerToken))) {
        throw 'Missing, interrupted or legacy pricing receipt. Independently review subscription history and the retained manifest before continuing.'
    }
}

function Restore-PricingIfUnchanged {
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$Reason
    )

    $current = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $Context.url, '--only-show-errors', '--output', 'json')
    if ((Get-PricingFingerprint $current.properties) -eq (Get-PricingFingerprint $Context.before)) { return }
    if ((Get-PricingFingerprint $current.properties) -ne (Get-PricingFingerprint $Context.desired)) {
        throw "Refusing to restore Defender pricing after $Reason because the shared setting changed after this lab wrote it."
    }
    $null = Set-PricingProperties -Url $Context.url -Properties $Context.before -Action "Defender pricing restore after $Reason"
    $check = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $Context.url, '--only-show-errors', '--output', 'json')
    if ((Get-PricingFingerprint $check.properties) -ne (Get-PricingFingerprint $Context.before)) { throw 'Restore not verified.' }
    $Context.state.pricingPhase = 'Restored'
    $Context.state.pricingChanged = $false
    Write-LabState $Context.state
}

trap {
    $original = $_
    if ($script:PricingRollbackContext) {
        try {
            Restore-PricingIfUnchanged -Context $script:PricingRollbackContext -Reason 'deployment failure'
            $script:PricingRollbackContext = $null
        }
        catch {
            throw "Deployment failed: $($original.Exception.Message) Automatic Defender pricing restore also failed: $($_.Exception.Message)"
        }
    }
    throw $original
}

function New-OwnerOnlyTempDirectory {
    $path = Join-Path ([System.IO.Path]::GetTempPath()) ("nine-lives-defender-{0}" -f [guid]::NewGuid().ToString('N'))
    $directory = [System.IO.Directory]::CreateDirectory($path)

    try {
        if ($IsWindows) {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            $acl = [System.Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner($identity.User)
            $acl.SetAccessRuleProtection($true, $false)
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                $identity.User,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $null = $acl.AddAccessRule($rule)
            [System.IO.FileSystemAclExtensions]::SetAccessControl($directory, $acl)
        }
        else {
            [System.IO.File]::SetUnixFileMode(
                $path,
                [System.IO.UnixFileMode]::UserRead -bor
                [System.IO.UnixFileMode]::UserWrite -bor
                [System.IO.UnixFileMode]::UserExecute
            )
        }

        return $path
    }
    catch {
        Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
}

function New-SecureHelmValuesFile {
    param(
        [Parameter(Mandatory)]
        [string]$Content
    )

    $directory = New-OwnerOnlyTempDirectory
    $path = Join-Path $directory 'values.json'

    try {
        [System.IO.File]::WriteAllText($path, $Content, [System.Text.UTF8Encoding]::new($false))

        if ($IsWindows) {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            $acl = [System.Security.AccessControl.FileSecurity]::new()
            $acl.SetOwner($identity.User)
            $acl.SetAccessRuleProtection($true, $false)
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                $identity.User,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $null = $acl.AddAccessRule($rule)
            [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]::new($path), $acl)
        }
        else {
            [System.IO.File]::SetUnixFileMode(
                $path,
                [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
            )
        }

        return [pscustomobject]@{
            Directory = $directory
            Path      = $path
        }
    }
    catch {
        Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
}

function Remove-SecureHelmValuesFile {
    param(
        [Parameter(Mandatory)]
        [object]$TemporaryValues
    )

    if (Test-Path -LiteralPath $TemporaryValues.Path) {
        Remove-Item -LiteralPath $TemporaryValues.Path -Force -ErrorAction Stop
    }
    if (Test-Path -LiteralPath $TemporaryValues.Directory) {
        Remove-Item -LiteralPath $TemporaryValues.Directory -Recurse -Force -ErrorAction Stop
    }
}

function Assert-DefenderHelmChartPublished {
    param(
        [Parameter(Mandatory)]
        [string]$Version
    )

    # Read-only registry lookup; it never contacts the cluster. Microsoft's
    # sensor changelog lists releases that were not published as chart tags, so
    # confirm the tag before anything is changed on its behalf.
    $null = helm show chart $DefenderHelmChart --version $Version
    if ($LASTEXITCODE -ne 0) {
        throw "Defender Helm chart version '$Version' could not be read from $DefenderHelmChart (Helm exit code $LASTEXITCODE). Compare the published tags and registry access, then choose a served version with -DefenderHelmChartVersion. The sensor was not changed."
    }
}

function Resolve-LabKubernetesVersion {
    param($State, $ExistingCluster, [string]$RequestedVersion, [string]$Location, [string]$SubscriptionId)
    $recorded = [string]$State.kubernetesVersion
    $liveVersion = [string]$ExistingCluster.currentKubernetesVersion
    if (-not $liveVersion) { $liveVersion = [string]$ExistingCluster.kubernetesVersion }
    if ($recorded -and $liveVersion -and $recorded -ne $liveVersion) {
        throw 'The live Kubernetes version differs from the ownership manifest; refusing an implicit upgrade or downgrade.'
    }
    if (-not $recorded -and $ExistingCluster) {
        $recorded = $liveVersion
    }
    if ($recorded) {
        if ($recorded -notmatch '^1\.[0-9]+\.[0-9]+$') { throw 'The existing cluster has no exact Kubernetes patch version; review its state before rerunning deployment.' }
        if ($RequestedVersion -and $RequestedVersion -ne $recorded) { throw 'Owned reruns must use the recorded Kubernetes version; upgrades require a separately reviewed operation.' }
        return $recorded
    }
    $versions = Invoke-AzJson -Arguments @('aks', 'get-versions', '--location', $Location, '--subscription', $SubscriptionId, '--only-show-errors', '--output', 'json')
    $candidates = @($versions.values | Where-Object { $_.isPreview -ne $true })
    if (-not $RequestedVersion) { $candidates = @($candidates | Where-Object { $_.isDefault -eq $true }) }
    $patches = @($candidates | ForEach-Object {
        if ([string]$_.version -match '^1\.[0-9]+\.[0-9]+$') { [string]$_.version }
        if ($_.patchVersions) { $_.patchVersions.PSObject.Properties.Name | Where-Object { $_ -match '^1\.[0-9]+\.[0-9]+$' } }
    } | Where-Object { [version]$_ -ge [version]'1.32.0' } | Sort-Object { [version]$_ } -Descending -Unique)
    if ($RequestedVersion) { $patches = @($patches | Where-Object { $_ -eq $RequestedVersion }) }
    if (-not $patches.Count) { throw 'No supported GA Kubernetes patch version was resolved for this region. Review az aks get-versions and provide -KubernetesVersion before deploying.' }
    return $patches[0]
}

function Get-ConflictingDefenderPolicyAssignments {
    param(
        [Parameter(Mandatory)]
        [string]$SubscriptionId,

        [Parameter(Mandatory)]
        [string]$ResourceGroupName
    )

    $assignments = @(Invoke-AzJson -Arguments @('policy', 'assignment', 'list', '--resource-group', $ResourceGroupName, '--subscription', $SubscriptionId, '--filter', 'atScope()', '--only-show-errors', '--output', 'json'))
    $definitionCache = @{}
    $conflicts = foreach ($assignment in $assignments) {
        $definitionId = [string]$assignment.policyDefinitionId
        if (-not $definitionId) { $definitionId = [string]$assignment.properties.policyDefinitionId }
        if (-not $definitionId) { throw 'Policy assignment inventory is missing a definition ID; sensor provisioning was stopped.' }
        $memberIds = @($definitionId)
        if ($definitionId -match '(?i)/policySetDefinitions/') {
            if ($definitionId -notmatch '^/(?:subscriptions/[0-9a-fA-F-]{36}/|providers/Microsoft.Management/managementGroups/[A-Za-z0-9_.()-]+/)?providers/Microsoft.Authorization/policySetDefinitions/[A-Za-z0-9_.()-]+$' -or
                @($definitionId.Split('/') | Where-Object { $_ -in @('.', '..') }).Count) {
                throw 'Policy initiative inventory contains a noncanonical ID; sensor provisioning was stopped.'
            }
            if (-not $definitionCache.ContainsKey($definitionId)) {
                $definition = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', "https://management.azure.com${definitionId}?api-version=2023-04-01", '--only-show-errors', '--output', 'json')
                if ($null -eq $definition.properties.policyDefinitions) { throw 'Policy initiative members could not be verified; sensor provisioning was stopped.' }
                $definitionCache[$definitionId] = @($definition.properties.policyDefinitions | ForEach-Object { [string]$_.policyDefinitionId })
            }
            $memberIds = $definitionCache[$definitionId]
        }
        if (@($memberIds | Where-Object { $_.EndsWith("/policyDefinitions/$DefenderPolicyDefinitionId", [StringComparison]::OrdinalIgnoreCase) }).Count) { $assignment }
    }
    return @($conflicts | Sort-Object -Property id -Unique)
}

function Get-ConflictingDefenderClusterResources {
    param([Parameter(Mandatory)][string]$Context)
    $resourceSelectors = @(
        @{ Kind = 'crd'; Name = 'policies.defender.microsoft.com' },
        @{ Kind = 'crd'; Name = 'policytemplates.defender.microsoft.com' },
        @{ Kind = 'crd'; Name = 'runtimepolicies.defender.microsoft.com' },
        @{ Kind = 'crd'; Name = 'securityartifactpolicies.defender.microsoft.com' },
        @{ Kind = 'clusterrole'; Name = 'defender-admission-controller-cluster-role' },
        @{ Kind = 'clusterrole'; Name = 'defender-admission-controller-resource-cluster-role' },
        @{ Kind = 'clusterrolebinding'; Name = 'defender-admission-controller-cluster-role-binding' },
        @{ Kind = 'clusterrolebinding'; Name = 'defender-admission-controller-cluster-resource-role-binding' }
    )

    $existing = @()
    foreach ($selector in $resourceSelectors) {
        $result = kubectl --context $Context get $selector.Kind $selector.Name --ignore-not-found --output name 2>$null
        Assert-LastExitCode -Action "Kubernetes preflight for $($selector.Kind)/$($selector.Name)"
        if (-not [string]::IsNullOrWhiteSpace(($result -join "`n"))) {
            $existing += $selector
        }
    }
    return $existing
}

function Restore-ClusterProtectionState {
    param(
        [Parameter(Mandatory)]
        [string]$SubscriptionId,

        [Parameter(Mandatory)]
        [string]$ResourceGroupName,

        [Parameter(Mandatory)]
        [string]$ClusterName,

        [Parameter(Mandatory)]
        [string]$ClusterId,

        [Parameter(Mandatory)]
        [bool]$DefenderWasEnabled,

        [Parameter()]
        [string]$DefenderWorkspaceId,

        [Parameter(Mandatory)]
        [bool]$ExclusionTagExisted,

        [Parameter()]
        [string]$ExclusionTagValue
    )

    $rollbackErrors = @()

    if ($DefenderWasEnabled) {
        $enableArguments = @(
            'aks', 'update',
            '--subscription', $SubscriptionId,
            '--resource-group', $ResourceGroupName,
            '--name', $ClusterName,
            '--enable-defender',
            '--output', 'none'
        )
        if ($DefenderWorkspaceId) {
            $enableArguments += @('--defender-config', "logAnalyticsWorkspaceResourceId=$DefenderWorkspaceId")
        }

        az @enableArguments 2>$null
        if ($LASTEXITCODE -ne 0) {
            $rollbackErrors += 'failed to re-enable the prior AKS Defender profile'
        }
    }

    if ($ExclusionTagExisted) {
        az tag update `
            --resource-id $ClusterId `
            --subscription $SubscriptionId `
            --operation merge `
            --tags "${DefenderExclusionTag}=$ExclusionTagValue" `
            --output none
    }
    else {
        az tag update `
            --resource-id $ClusterId `
            --subscription $SubscriptionId `
            --operation delete `
            --tags $DefenderExclusionTag `
            --output none
    }
    if ($LASTEXITCODE -ne 0) {
        $rollbackErrors += 'failed to restore the prior Defender auto-provision exclusion tag state'
    }

    if ($rollbackErrors.Count -gt 0) {
        throw ('Cluster protection rollback was incomplete: {0}.' -f ($rollbackErrors -join '; '))
    }
}

Write-Host "`n=== AKS Runtime Security Lab ===" -ForegroundColor Cyan
Write-Host "Project:        $ProjectName"
Write-Host "Resource Group: $ResourceGroup"
Write-Host "Location:       $Location"
Write-Host ""

# ---------- Pre-flight checks ----------
Write-Host "[1/7] Pre-flight checks..." -ForegroundColor Yellow

if ($PreparePrivateAccess -and ($Destroy -or $EnableSentinelRules)) {
    throw 'Private access preparation cannot be combined with destruction or rule activation.'
}
$requiredTools = if ($Destroy -or $WhatIfPreference -or $PreparePrivateAccess) { @('az') } else { @('az', 'kubectl', 'kubelogin', 'helm') }
$toolInstallLinks = @{
    az      = 'https://learn.microsoft.com/cli/azure/install-azure-cli'
    kubectl = 'https://kubernetes.io/docs/tasks/tools/'
    kubelogin = 'https://learn.microsoft.com/azure/aks/kubelogin-authentication'
    helm    = 'https://helm.sh/docs/intro/install/'
}
foreach ($tool in $requiredTools) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "$tool is required but not installed. See $($toolInstallLinks[$tool])"
    }
}

$account = Invoke-AzJson -Arguments @('account', 'show', '--query', '{id:id,name:name,tenantId:tenantId}', '--output', 'json')
if (-not $account.id -or -not $account.tenantId) {
    throw "Azure CLI is not signed in. Run 'az login' and select the intended subscription."
}
Write-Host "  Subscription: $($account.name) ($($account.id))"

$subscriptionId = [string]$account.id
$resourceGroupId = "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup"
$workspaceId = "$resourceGroupId/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
$pricingUrl = "https://management.azure.com/subscriptions/$subscriptionId/providers/Microsoft.Security/pricings/Containers?api-version=$PricingApiVersion"
$state = Read-LabState
$existingResourceGroup = Get-LabResourceGroup

if ($state) {
    Assert-LabStateContext -State $state -SubscriptionId $subscriptionId -ExpectedResourceGroupId $resourceGroupId
    if ($state.projectName -ne $ProjectName -or $state.workspaceId -ne $workspaceId) {
        throw 'Ownership manifest does not match this project and workspace.'
    }
    if ($state.tenantId -and $state.tenantId -ne $account.tenantId) { throw 'Ownership manifest belongs to a different tenant.' }
    if ($existingResourceGroup -and [string]$existingResourceGroup.tags.$OwnershipTagName -ne [string]$state.ownerToken) {
        throw "Refusing to use resource group '$ResourceGroup': its ownership tag does not match the manifest."
    }
}
elseif ($existingResourceGroup) {
    throw "Refusing to adopt pre-existing resource group '$ResourceGroup' without this lab's ownership manifest."
}

# ---------- Destroy ----------
if ($Destroy) {
    if (-not $state) {
        throw "Cleanup requires the exact ownership manifest: $StatePath"
    }

    Assert-PricingReceipt $state
    $pricingCurrent = $null
    $pricingAlreadyRestored = $false
    if ([bool]$state.pricingChanged) {
        $pricingCurrent = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $pricingUrl, '--only-show-errors', '--output', 'json')
        $pricingAlreadyRestored = (Get-PricingFingerprint $pricingCurrent.properties) -eq (Get-PricingFingerprint $state.pricingBefore)
        if (-not $pricingAlreadyRestored -and (Get-PricingFingerprint $pricingCurrent.properties) -ne (Get-PricingFingerprint $state.pricingApplied)) {
            throw 'Refusing cleanup because the shared Defender pricing setting changed after this lab configured it.'
        }
    }

    if ($state.tenantId -ne $account.tenantId -or -not $state.runtimeProof.clusterResourceUid -or
        $state.runtimeProof.nodeResourceGroup -isnot [string] -or
        $state.runtimeProof.nodeResourceGroup -notmatch '^[a-z0-9_][a-z0-9_.()-]{0,89}$' -or
        $state.runtimeProof.nodeResourceGroup -eq $ResourceGroup) {
        throw 'Missing cluster or managed node group receipt. Review the original deployment manually.'
    }
    if ($existingResourceGroup) {
        $checkedInventory = Get-CheckedCleanupInventory
        Write-Host "Verified lab and AKS-managed resources:`n$checkedInventory"
    }
    if ($existingResourceGroup -and -not $WhatIfPreference) {
        # ShouldProcess asks only when the caller passes -Confirm, and Enter alone
        # means Yes there. So ask here first, unless the caller passed
        # -Confirm:$false. The $true makes No the default answer.
        $yesToAll = $false
        $noToAll = $false
        if (-not ($PSBoundParameters.ContainsKey('Confirm') -and -not $PSBoundParameters['Confirm']) -and
            -not $PSCmdlet.ShouldContinue("Delete $resourceGroupId and the AKS-managed resources listed above?", 'Delete this lab',
                $true, [ref]$yesToAll, [ref]$noToAll)) {
            throw 'Deletion declined. No cleanup changes were made.'
        }
        if (-not $PSCmdlet.ShouldProcess($resourceGroupId, 'Delete exact manifest-owned resource group')) {
            throw 'Deletion declined. No cleanup changes were made.'
        }
        if ((Get-CheckedCleanupInventory) -cne $checkedInventory) {
            throw 'Resource inventory changed after review. No cleanup changes were made.'
        }
        az group delete --name $ResourceGroup --subscription $subscriptionId --yes
        Assert-LastExitCode -Action "Resource-group deletion for $ResourceGroup"
    }
    if (-not $WhatIfPreference) {
        $remainingGroup = Get-LabResourceGroup
        if ($remainingGroup) {
            throw "Resource group '$ResourceGroup' still exists; the manifest was retained for a safe retry."
        }
        # Keep protection in place until deletion is verified. A retained manifest
        # makes a failed restore (or a prior successful restore) safely resumable.
        $nodeExists = Invoke-AzJson -Arguments @('group','exists','--name',$state.runtimeProof.nodeResourceGroup,
            '--subscription',$subscriptionId,'--output','json')
        if ($nodeExists -isnot [bool] -or $nodeExists) { throw 'Managed node group absence is unverified. Pricing and manifest retained.' }
        if ([bool]$state.pricingChanged) {
            $pricingLatest = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $pricingUrl, '--only-show-errors', '--output', 'json')
            $expectedPricing = if ($pricingAlreadyRestored) { $state.pricingBefore } else { $state.pricingApplied }
            if ((Get-PricingFingerprint $pricingLatest.properties) -ne (Get-PricingFingerprint $expectedPricing)) { throw 'Shared pricing changed during deletion; manifest retained and pricing not overwritten.' }
        }
        if ([bool]$state.pricingChanged -and -not $pricingAlreadyRestored) {
            if (-not $PSCmdlet.ShouldProcess('Defender for Containers pricing', 'Restore captured pre-lab shared setting after verified deletion')) { throw 'Pricing restoration declined. Manifest retained.' }
            $pricingLatest = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $pricingUrl, '--only-show-errors', '--output', 'json')
            if ((Get-PricingFingerprint $pricingLatest.properties) -ne (Get-PricingFingerprint $state.pricingApplied)) { throw 'Shared pricing changed before restoration. Manifest retained.' }
            $null = Set-PricingProperties -Url $pricingUrl -Properties $state.pricingBefore -Action 'Defender for Containers pricing restore'
            $restored = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $pricingUrl, '--only-show-errors', '--output', 'json')
            if ((Get-PricingFingerprint $restored.properties) -ne (Get-PricingFingerprint $state.pricingBefore)) { throw 'Shared pricing restore was not verified; manifest retained.' }
        }
        if ($state.pricingChanged) {
            $state.pricingPhase = 'Restored'
            $state.pricingChanged = $false
            Write-LabState $state
        }
        if ($PSCmdlet.ShouldProcess($StatePath, 'Remove ownership manifest after verified cleanup')) {
            Remove-Item -LiteralPath $StatePath -Force
        }
        else { throw 'Receipt removal declined. Manifest retained.' }
        Write-Host '[+] Both groups are absent. Pricing review complete and receipt removed.' -ForegroundColor Green
    }
    else {
        Write-Host '[+] Cleanup preview complete; no changes were made.' -ForegroundColor Cyan
    }
    return
}

if ($state -and $state.accessMode -cne 'PrivateEntra') {
    throw 'Legacy public cluster receipt. Use a new project for private AKS or review cleanup with the original receipt.'
}
if ($PreparePrivateAccess -and $existingResourceGroup) {
    throw 'Preparation requires a new cluster. Resume without -PreparePrivateAccess.'
}
if ($env:KUBECONFIG -and (-not [IO.Path]::IsPathFullyQualified($env:KUBECONFIG) -or
        $env:KUBECONFIG.Contains([IO.Path]::PathSeparator))) {
    throw 'Use one absolute KUBECONFIG file for the private lab.'
}
$liveCluster = $null
if ($existingResourceGroup) {
    $liveCluster = Invoke-AzJson -Arguments @('aks', 'show', '--resource-group', $ResourceGroup, '--name', $ProjectName, '--subscription', $subscriptionId, '--output', 'json')
    if (-not $state.runtimeProof) { throw 'Existing cluster has no immutable identity receipt. Reconcile manually.' }
    Assert-LiveCluster -State $state -Cluster $liveCluster
}
$helmRollbackArgument = '--atomic'
$sensorChartVersion = $null
$verifiedChartVersion = $null
if (-not $Destroy -and -not $WhatIfPreference -and -not $PreparePrivateAccess) {
    $helmVersion = [string](helm version --short)
    Assert-LastExitCode -Action 'Helm version lookup'
    if ($helmVersion -notmatch '^v([34])\.') { throw 'Use a supported Helm 3 or 4 release; the installed major version could not be verified.' }
    if ($Matches[1] -eq '4') { $helmRollbackArgument = '--rollback-on-failure' }

    # An explicit request or a first deployment already determines the chart
    # version, so confirm the registry serves it before the first cloud write.
    # A rerun without the parameter keeps the installed release's version,
    # which is only readable after the kubeconfig context is verified (step 5).
    if ($DefenderHelmChartVersion -or -not $existingResourceGroup) {
        $verifiedChartVersion = if ($DefenderHelmChartVersion) { $DefenderHelmChartVersion } else { $DefenderHelmChartDefaultVersion }
        Assert-DefenderHelmChartPublished -Version $verifiedChartVersion
        Write-Host "  Defender Helm chart $verifiedChartVersion is served by the registry."
    }
}
$resolvedVersion = Resolve-LabKubernetesVersion -State $state -ExistingCluster $liveCluster -RequestedVersion $KubernetesVersion -Location $Location -SubscriptionId $subscriptionId

$currentPricingResource = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $pricingUrl, '--only-show-errors', '--output', 'json')
$currentPricing = Get-WritablePricingProperties $currentPricingResource.properties

if ($state) {
    Assert-PricingReceipt $state
    $pricingBefore = $state.pricingBefore
    $desiredPricing = $state.pricingDesired
    $currentFingerprint = Get-PricingFingerprint $currentPricing
    $beforeFingerprint = Get-PricingFingerprint $pricingBefore
    $expected = if ($state.pricingChanged) { $state.pricingApplied } else { $pricingBefore }
    if ($currentFingerprint -ne (Get-PricingFingerprint $expected)) {
        throw 'Shared Defender pricing drifted from the verified receipt. Review independently.'
    }
    $defenderPlanNeedsUpdate = -not $state.pricingChanged -and $currentFingerprint -ne (Get-PricingFingerprint $desiredPricing)
    $ownerToken = [string]$state.ownerToken
}
else {
    $pricingBefore = $currentPricing
    $desiredPricing = New-DesiredPricingProperties $currentPricingResource.properties
    $defenderPlanNeedsUpdate = (Get-PricingFingerprint $pricingBefore) -ne (Get-PricingFingerprint $desiredPricing)
    $ownerToken = [guid]::NewGuid().ToString('N')
    $ruleSlugs = @('binary-drift-prod', 'container-malware', 'kubectl-exec')
    $state = [ordered]@{
        version = 1
        projectName = $ProjectName
        ownerToken = $ownerToken
        subscriptionId = $subscriptionId
        tenantId = [string]$account.tenantId
        accessMode = 'PrivateEntra'
        kubernetesVersion = $resolvedVersion
        resourceGroupId = $resourceGroupId
        workspaceId = $workspaceId
        pricingPhase = 'Unchanged'
        pricingChanged = $false
        pricingApplied = $null
        pricingOwner = $null
        pricingBefore = $pricingBefore
        pricingDesired = $desiredPricing
        sentinelRules = @($ruleSlugs | ForEach-Object {
            [ordered]@{ slug = $_; id = Get-StableGuid "$ownerToken|$workspaceId|rule|$_" }
        })
        sentinelWorkbookId = Get-StableGuid "$ownerToken|$workspaceId|workbook"
    }
}
if (-not $state.kubernetesVersion) { $state | Add-Member NoteProperty kubernetesVersion $resolvedVersion }

if ($WhatIfPreference) {
    if ($PreparePrivateAccess) {
        Write-Host 'Deployment Preview Only. Stage private AKS infrastructure and receipt, then stop before pricing, kubeconfig and Helm.'
        return
    }
    $sentinelPreview = if ($SkipSentinel) { 'Skip Sentinel rules and workbook' } else { 'Preflight and deploy 3 owned Sentinel rules and 1 owned workbook' }
    $sensorChartPreview = if ($DefenderHelmChartVersion) {
        "$DefenderHelmChartVersion (requested with -DefenderHelmChartVersion)"
    }
    elseif ($existingResourceGroup) {
        "kept from an existing $DefenderHelmReleaseName release; $DefenderHelmChartDefaultVersion (script default) when none is installed"
    }
    else {
        "$DefenderHelmChartDefaultVersion (script default)"
    }
    Write-Host "`n=== Deployment Preview Only ===" -ForegroundColor Yellow
    Write-Host @"

No Azure, Kubernetes, Helm, kubeconfig, or local secret-file mutations were performed.

Planned changes:
  - Deploy private Entra-only AKS cluster: $ProjectName (Kubernetes $resolvedVersion, 1 node, Standard_D4s_v3)
  - Deploy workspace:   $WorkspaceName
  - Merge required Defender for Containers settings while preserving other extensions/properties
  - Replace the managed AKS Defender profile with the Defender Helm chart
    Chart version: $sensorChartPreview
    (this preview does not ask the registry whether that version is published)
  - Enable the Helm anti-malware collector
  - $sentinelPreview

Manual step after a real deployment:
  Configure the binary drift policy and a gated-deployment rule in Defender for Cloud.
"@
    return
}

if (
    -not $PreparePrivateAccess -and $defenderPlanNeedsUpdate -and
    $env:CONFIRM_SUBSCRIPTION_SCOPE -ne 'ENABLE-DEFENDER-FOR-CONTAINERS'
) {
    throw @'
This deployment would enable or change paid Defender for Containers settings at subscription scope.
Review the active subscription and pricing, then set CONFIRM_SUBSCRIPTION_SCOPE=ENABLE-DEFENDER-FOR-CONTAINERS to continue.
No deployment changes were made.
'@
}

if (-not (Test-Path -LiteralPath $StatePath)) {
    Write-LabState -State $state
}
else {
    $state | Add-Member -NotePropertyName tenantId -NotePropertyValue ([string]$account.tenantId) -Force
    Write-LabState -State $state
}

# ---------- Deploy Infrastructure ----------
Write-Host "`n[2/7] Deploying infrastructure (Bicep)..." -ForegroundColor Yellow

$bicepPath = Join-Path $LabRoot 'bicep/main.bicep'

if ($PSCmdlet.ShouldProcess("Subscription", "Deploy Bicep template")) {
    # Confirm the group still matches the reviewed state after the prompt.
    $latestGroup = Get-LabResourceGroup
    if ([bool]$latestGroup -ne [bool]$existingResourceGroup -or
        ($latestGroup -and $latestGroup.tags.$OwnershipTagName -cne $ownerToken)) {
        throw 'Resource group changed during confirmation. Deployment stopped.'
    }
    $deployment = az deployment sub create `
        --name "aks-$ProjectName-$Location" `
        --subscription $subscriptionId `
        --location $Location `
        --template-file $bicepPath `
        --parameters projectName=$ProjectName location=$Location ownerToken=$ownerToken kubernetesVersion=$resolvedVersion `
        --query 'properties.outputs' -o json | ConvertFrom-Json
    Assert-LastExitCode -Action 'AKS lab infrastructure deployment'

    $clusterName = $deployment.clusterName.value
    $deployedWorkspaceId = $deployment.workspaceId.value
    $deployedResourceGroupId = $deployment.resourceGroupId.value
    if ($clusterName -cne $ProjectName -or $deployedWorkspaceId -ne $workspaceId -or $deployedResourceGroupId -ne $resourceGroupId) {
        throw 'The infrastructure deployment did not return the expected cluster and workspace outputs.'
    }

    $ownedResourceGroup = Get-LabResourceGroup
    if ([string]$ownedResourceGroup.tags.$OwnershipTagName -ne $ownerToken) {
        throw 'Resource group deployment did not preserve the manifest ownership token.'
    }
    $liveCluster = Invoke-AzJson -Arguments @('aks', 'show', '--resource-group', $ResourceGroup, '--name', $ProjectName, '--subscription', $subscriptionId, '--output', 'json')
    Assert-LiveCluster -State $state -Cluster $liveCluster

    if ($liveCluster.nodeResourceGroup -isnot [string] -or
        $liveCluster.nodeResourceGroup -notmatch '^[a-z0-9_][a-z0-9_.()-]{0,89}$' -or $liveCluster.nodeResourceGroup -eq $ResourceGroup) {
        throw 'Deployed cluster did not identify a separate managed node group. Reconcile manually.'
    }
    Write-Host "  AKS Cluster:  $clusterName" -ForegroundColor Green
    Write-Host "  Workspace:    $WorkspaceName" -ForegroundColor Green
}
else { throw 'Infrastructure deployment declined. Deployment incomplete. Keep the receipt.' }

# Persist ARM identity before private network and operator RBAC setup. A
# pending receipt cannot authorize runtime operations or replace a prior proof.
if (-not $state.runtimeProof) {
    $pending = [pscustomobject]@{
        pendingPrivateAccess = $true
        clusterResourceId = [string]$liveCluster.id
        clusterResourceUid = [string]$liveCluster.resourceUid
        nodeResourceGroup = [string]$liveCluster.nodeResourceGroup
        privateFqdn = [string]$liveCluster.privateFqdn
    }
    if ($state -is [System.Collections.IDictionary]) { $state['runtimeProof'] = $pending }
    else { $state | Add-Member -NotePropertyName runtimeProof -NotePropertyValue $pending -Force }
    Write-LabState -State $state
}
if ($PreparePrivateAccess) {
    Write-Host 'Private infrastructure provisioned. Charges can accrue. Follow the private access instructions before resuming.'
    return
}

# Check network and authenticated Kubernetes access before any pricing write.
Write-Host "`n[3/7] Checking private AKS access..." -ForegroundColor Yellow
if ($PSCmdlet.ShouldProcess($clusterName, "Get AKS credentials")) {
    $fileArgs = if ($env:KUBECONFIG) { @('--file', $env:KUBECONFIG) } else { @() }
    az aks get-credentials `
        --subscription $subscriptionId `
        --resource-group $ResourceGroup `
        --name $clusterName `
        --format exec --context "nlzt-$ownerToken" --overwrite-existing @fileArgs
    Assert-LastExitCode -Action 'AKS kubeconfig update'
    $identity = Get-KubeClusterProof -State $state -Cluster $liveCluster -Initialize
    $state.runtimeProof = $identity.proof
    Write-LabState -State $state
}
else { throw 'AKS credential setup declined. Deployment incomplete. Keep the receipt.' }

# ---------- Enable Defender for Containers ----------
Write-Host "`n[4/7] Enabling Defender for Containers plan..." -ForegroundColor Yellow

if ($defenderPlanNeedsUpdate -and $PSCmdlet.ShouldProcess("Subscription", "Enable Defender for Containers")) {
    $latestPricing = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $pricingUrl, '--only-show-errors', '--output', 'json')
    if ((Get-PricingFingerprint $latestPricing.properties) -ne (Get-PricingFingerprint $currentPricing)) {
        throw 'Shared Defender pricing changed during infrastructure deployment; no pricing write was attempted.'
    }
    $state.pricingPhase = 'Attempted'
    Write-LabState $state
    $appliedResponse = Set-PricingProperties -Url $pricingUrl -Properties $desiredPricing -Action 'Defender for Containers configuration'
    # Bind rollback/drift checks to the PUT response, not a later GET that may
    # contain another operator's change. This is best-effort compare-before-write;
    # the pricing API does not expose a conditional-write token in this contract.
    $appliedPricing = Get-WritablePricingProperties $appliedResponse
    $state.pricingApplied = $appliedPricing
    $state.pricingChanged = $true
    $state.pricingOwner = $state.ownerToken
    $state.pricingPhase = 'Applied'
    Write-LabState $state
    $script:PricingRollbackContext = [pscustomobject]@{
        url = $pricingUrl
        before = $pricingBefore
        desired = $appliedPricing
        state = $state
    }
    Assert-DesiredPricingApplied -Actual $appliedResponse -Desired $desiredPricing
    $writtenPricing = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $pricingUrl, '--only-show-errors', '--output', 'json')
    if ((Get-PricingFingerprint $writtenPricing.properties) -ne (Get-PricingFingerprint $appliedPricing)) {
        throw 'Defender for Containers changed after the pricing write; manifest retained and shared state will not be overwritten.'
    }

    Write-Host "  Defender for Containers: Enabled (with AntiMalware)" -ForegroundColor Green
}
elseif ($defenderPlanNeedsUpdate) {
    throw 'Pricing update declined. Deployment incomplete. Keep the receipt.'
}
else {
    Write-Host "  Defender for Containers: Required subscription settings already enabled" -ForegroundColor Green
}

# ---------- Deploy Defender Sensor via Helm ----------
Write-Host "`n[5/7] Deploying Defender sensor via Helm (with anti-malware)..." -ForegroundColor Yellow

if ($PSCmdlet.ShouldProcess($clusterName, "Deploy Defender sensor via Helm")) {
    $subscriptionId = $account.id
    $clusterJson = az aks show `
        --subscription $subscriptionId `
        --resource-group $ResourceGroup `
        --name $clusterName `
        --output json
    Assert-LastExitCode -Action 'AKS cluster state lookup'
    $cluster = ($clusterJson -join "`n") | ConvertFrom-Json
    Assert-LiveCluster -State $state -Cluster $cluster
    $clusterRegion = [string]$cluster.location
    $clusterId = [string]$cluster.id
    if (-not $clusterRegion -or -not $clusterId) {
        throw 'AKS cluster state did not include its location and resource ID.'
    }

    $priorDefenderEnabled = $false
    if ($null -ne $cluster.securityProfile.defender.securityMonitoring.enabled) {
        $priorDefenderEnabled = [bool]$cluster.securityProfile.defender.securityMonitoring.enabled
    }
    $priorDefenderWorkspaceId = [string]$cluster.securityProfile.defender.logAnalyticsWorkspaceResourceId

    $priorExclusionTag = $null
    if ($cluster.tags) {
        $priorExclusionTag = $cluster.tags.PSObject.Properties[$DefenderExclusionTag]
    }
    $priorExclusionTagExisted = $null -ne $priorExclusionTag
    $priorExclusionTagValue = if ($priorExclusionTagExisted) { [string]$priorExclusionTag.Value } else { $null }

    # Microsoft's Helm flow stops before mutation when the auto-provisioning
    # policy could redeploy a competing managed sensor.
    $conflictingPolicies = @(Get-ConflictingDefenderPolicyAssignments `
        -SubscriptionId $subscriptionId `
        -ResourceGroupName $ResourceGroup)
    if ($conflictingPolicies.Count -gt 0) {
        $policySummary = $conflictingPolicies | ForEach-Object {
            '{0} ({1})' -f $_.name, $_.scope
        }
        throw ('Conflicting Defender auto-provision policy assignments found: {0}. Remove or exempt the lab scope before installing the Helm-managed sensor.' -f ($policySummary -join '; '))
    }

    $helmReleaseJson = helm list --kube-context $identity.context --all --namespace mdc --output json
    Assert-LastExitCode -Action 'Existing Defender Helm release lookup'
    $helmReleases = if ([string]::IsNullOrWhiteSpace(($helmReleaseJson -join "`n"))) {
        @()
    }
    else {
        @((($helmReleaseJson -join "`n") | ConvertFrom-Json))
    }
    $defenderReleases = @($helmReleases | Where-Object {
        $_.chart -like "$DefenderHelmChartName-*"
    })
    $conflictingReleases = @($defenderReleases | Where-Object {
        $_.name -ne $DefenderHelmReleaseName
    })
    if ($conflictingReleases.Count -gt 0) {
        throw ('A Defender Helm release already exists under a different name: {0}. Reuse or remove that release before continuing.' -f (($conflictingReleases.name | Sort-Object -Unique) -join ', '))
    }

    $currentRelease = @($defenderReleases | Where-Object {
        $_.name -eq $DefenderHelmReleaseName
    })
    $currentReleaseExists = $currentRelease.Count -gt 0
    $conflictingClusterResources = @(if (-not $currentReleaseExists) {
        Get-ConflictingDefenderClusterResources -Context $identity.context
    })
    if ($conflictingClusterResources.Count -gt 0) {
        $inventory = ($conflictingClusterResources | ForEach-Object { "$($_.Kind)/$($_.Name)" }) -join ', '
        throw "Cluster-wide resource conflict: $inventory. Inventory only. Verify object UIDs, ownership and dependencies separately before any cleanup."
    }

    # An omitted -DefenderHelmChartVersion keeps the installed chart version, so
    # a changed script default never upgrades or downgrades an owned sensor.
    $installedChartVersion = if ($currentReleaseExists) {
        ([string]$currentRelease[0].chart).Substring($DefenderHelmChartName.Length + 1)
    }
    if ($DefenderHelmChartVersion) {
        $sensorChartVersion = $DefenderHelmChartVersion
        if ($currentReleaseExists -and $installedChartVersion -ne $sensorChartVersion) {
            Write-Host "  Sensor chart: moving the installed release from $installedChartVersion to the requested $sensorChartVersion." -ForegroundColor Yellow
        }
    }
    elseif ($currentReleaseExists) {
        if ($installedChartVersion -notmatch $DefenderHelmChartVersionPattern) {
            throw "The existing '$DefenderHelmReleaseName' Helm release does not report a recognizable chart version. Review 'helm list --namespace mdc' and pass -DefenderHelmChartVersion explicitly."
        }
        $sensorChartVersion = $installedChartVersion
        if ($sensorChartVersion -ne $DefenderHelmChartDefaultVersion) {
            Write-Host "  Sensor chart: keeping the installed $sensorChartVersion (script default: $DefenderHelmChartDefaultVersion); pass -DefenderHelmChartVersion to change it." -ForegroundColor Yellow
        }
        else {
            Write-Host "  Sensor chart: keeping the installed $sensorChartVersion." -ForegroundColor Gray
        }
    }
    else {
        $sensorChartVersion = $DefenderHelmChartDefaultVersion
    }
    if ($sensorChartVersion -ne $verifiedChartVersion) {
        Assert-DefenderHelmChartPublished -Version $sensorChartVersion
    }

    # The reviewed 0.11.5 chart makes legacy workspace credentials optional, and
    # Microsoft's current Helm guidance installs the chart without them. Use that
    # identity-based publication path for whichever version is selected.
    # JSON is valid YAML; retain the private temporary-file boundary for values.
    $helmValuesObject = @{
        global = @{
            cloudIdentifiers = @{
                Azure = @{
                    subscriptionId  = $subscriptionId
                    resourceGroupName = $ResourceGroup
                    clusterName     = $clusterName
                    region          = $clusterRegion
                }
            }
        }
        'microsoft-defender-for-containers-sensor' = @{
            antimalwareCollector = @{
                enabled = $true
            }
        }
    }
    $helmValuesJson = $helmValuesObject | ConvertTo-Json -Depth 10 -Compress
    $temporaryValues = New-SecureHelmValuesFile -Content $helmValuesJson
    $helmValuesObject = $null
    $helmValuesJson = $null

    try {
        try {
            # A Helm-managed sensor must not coexist with the AKS Defender profile.
            az aks update `
                --subscription $subscriptionId `
                --resource-group $ResourceGroup `
                --name $clusterName `
                --disable-defender `
                --output none 2>$null
            Assert-LastExitCode -Action 'Disabling the automatically managed Defender profile'

            # Exclude this cluster from automatic rediscovery while the sensor is Helm-managed.
            az tag update `
                --subscription $subscriptionId `
                --resource-id $clusterId `
                --operation merge `
                --tags "${DefenderExclusionTag}=true" `
                --output none
            Assert-LastExitCode -Action 'Applying the Defender Helm-management exclusion tag'

            helm upgrade --install $DefenderHelmReleaseName `
                $DefenderHelmChart `
                --kube-context $identity.context `
                --version $sensorChartVersion `
                --namespace mdc `
                --create-namespace `
                --values $temporaryValues.Path `
                $helmRollbackArgument `
                --wait `
                --timeout 10m
            Assert-LastExitCode -Action 'Defender sensor Helm deployment'
        }
        catch {
            $deploymentError = $_
            Write-Warning 'Defender Helm deployment failed. Restoring the cluster protection state captured before installation.'
            try {
                Restore-ClusterProtectionState `
                    -SubscriptionId $subscriptionId `
                    -ResourceGroupName $ResourceGroup `
                    -ClusterName $clusterName `
                    -ClusterId $clusterId `
                    -DefenderWasEnabled $priorDefenderEnabled `
                    -DefenderWorkspaceId $priorDefenderWorkspaceId `
                    -ExclusionTagExisted $priorExclusionTagExisted `
                    -ExclusionTagValue $priorExclusionTagValue
            }
            catch {
                throw ('Defender Helm deployment failed: {0} Rollback also failed: {1}' -f $deploymentError.Exception.Message, $_.Exception.Message)
            }
            throw ('Defender Helm deployment failed; the prior Defender profile and exclusion-tag state were restored. Cause: {0}' -f $deploymentError.Exception.Message)
        }
    }
    finally {
        Remove-SecureHelmValuesFile -TemporaryValues $temporaryValues
    }

    Write-Host "  Defender sensor: Deployed via Helm chart $sensorChartVersion (with anti-malware)" -ForegroundColor Green

    # Wait for sensor pods to come up
    Write-Host "  Waiting for Defender sensor pods..." -ForegroundColor Gray
    $retries = 0
    $maxRetries = 12
    while ($retries -lt $maxRetries) {
        $podJson = kubectl --context $identity.context get pods -n mdc -o json 2>$null
        Assert-LastExitCode -Action 'Defender sensor readiness lookup'
        $defenderPods = @((($podJson -join "`n") | ConvertFrom-Json).items | Where-Object {
            $_.metadata.name -match '(?i)(microsoft-defender|defender)'
        })
        $unreadyPods = @($defenderPods | Where-Object {
            $_.status.phase -ne 'Running' -or
            @($_.status.containerStatuses).Count -eq 0 -or
            @($_.status.containerStatuses | Where-Object { -not $_.ready }).Count -gt 0
        })
        if ($defenderPods.Count -gt 0 -and $unreadyPods.Count -eq 0) {
            Write-Host "  Defender sensor pods: Ready" -ForegroundColor Green
            break
        }
        $retries++
        Start-Sleep -Seconds 10
    }
    if ($retries -eq $maxRetries) {
        throw 'Defender sensor pods did not reach Running/Ready state before the deployment timeout.'
    }
}
else { throw 'Defender sensor installation declined. Deployment incomplete. Keep the receipt.' }

# ---------- Deploy Sentinel Rules ----------
if (-not $SkipSentinel) {
    Write-Host "`n[6/7] Deploying Sentinel analytics rules..." -ForegroundColor Yellow

    $subscriptionId = $account.id
    $apiVersion = '2024-03-01'
    $baseUrl = "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName/providers/Microsoft.SecurityInsights/alertRules"

    # Enable Defender for Cloud data connector (creates SecurityAlert table)
    $connectorUrl = "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName/providers/Microsoft.SecurityInsights/dataConnectors/defender-for-cloud-connector?api-version=$apiVersion"
    $connectorBody = @{
        kind       = 'AzureSecurityCenter'
        properties = @{
            dataTypes = @{
                alerts = @{ state = 'Enabled' }
            }
            subscriptionId = $subscriptionId
        }
    } | ConvertTo-Json -Depth 5
    # The connector, every rule, and the workbook are all preflighted before
    # the first Sentinel write below.

    # Rule definitions
    $rules = @(
        @{
            slug     = 'binary-drift-prod'
            name     = 'LAB - Binary Drift Across Namespaces'
            legacyName = 'LAB - Binary Drift in Production Namespace'
            severity = 'High'
            query    = @'
union isfuzzy=true (datatable(TimeGenerated:datetime,ResourceId:string,SystemAlertId:string,AlertType:string,AlertName:string,Entities:string,ExtendedProperties:string,CompromisedEntity:string,AlertSeverity:string)[]), (SecurityAlert | where ingestion_time() > ago(10m))
| where AlertType has_any ("DriftDetection", "BinaryDrift")
    or AlertName has "drift"
| extend SourceEventId = iff(isnotempty(SystemAlertId), SystemAlertId, tostring(new_guid()))
| summarize arg_max(TimeGenerated, *) by ResourceId, SourceEventId
| extend ParsedEntities = parse_json(Entities)
| extend ExtProps = parse_json(ExtendedProperties)
| mv-expand Entity = ParsedEntities
| where tostring(Entity.Type) == "container"
| extend ContainerName = tostring(Entity.Name)
| extend PodName = tostring(Entity.Pod.Name)
| extend Namespace = tostring(Entity.Pod.Namespace.Name)
| extend ClusterName = CompromisedEntity
| extend DriftedBinary = tostring(ExtProps["Suspicious Process"])
| where isnotempty(ContainerName)
| project TimeGenerated, ResourceId, SourceEventId, AlertSeverity, ClusterName,
    Namespace, PodName, ContainerName, DriftedBinary
'@
            tactics  = @('Execution', 'CommandAndControl')
            techniques = @('T1059', 'T1105')
        },
        @{
            slug     = 'container-malware'
            name     = 'LAB - Container Malware Detected'
            severity = 'High'
            query    = @'
union isfuzzy=true (datatable(TimeGenerated:datetime,ResourceId:string,SystemAlertId:string,AlertType:string,AlertName:string,Entities:string,ExtendedProperties:string,CompromisedEntity:string,AlertSeverity:string)[]), (SecurityAlert | where ingestion_time() > ago(10m))
| where AlertType has "MalwareDetected"
    or AlertName has_any ("malware", "Malicious file")
| extend SourceEventId = iff(isnotempty(SystemAlertId), SystemAlertId, tostring(new_guid()))
| summarize arg_max(TimeGenerated, *) by ResourceId, SourceEventId
| extend ParsedEntities = parse_json(Entities)
| extend ExtProps = parse_json(ExtendedProperties)
| mv-expand Entity = ParsedEntities
| where tostring(Entity.Type) == "container"
| extend ContainerName = tostring(Entity.Name)
| extend PodName = tostring(Entity.Pod.Name)
| extend Namespace = tostring(Entity.Pod.Namespace.Name)
| extend ClusterName = CompromisedEntity
| extend MalwareName = tostring(ExtProps["Malware Name"])
| extend FilePath = tostring(ExtProps["Suspicious Process"])
| extend ActionTaken = tostring(ExtProps["Action Taken"])
| where isnotempty(ContainerName)
| project TimeGenerated, ResourceId, SourceEventId, AlertSeverity, MalwareName,
    FilePath, ActionTaken, ClusterName, Namespace,
    PodName, ContainerName
'@
            tactics  = @('Execution', 'CommandAndControl')
            techniques = @('T1204', 'T1105')
        },
        @{
            slug     = 'kubectl-exec'
            name     = 'LAB - Suspicious kubectl exec into Container'
            severity = 'Medium'
            query    = @'
AzureDiagnostics
| where Category == "kube-audit"
| where ingestion_time() > ago(10m)
| extend RequestObject = parse_json(log_s)
| extend Verb = tostring(RequestObject.verb)
| extend RequestURI = tostring(RequestObject.requestURI)
| extend UserAgent = tostring(RequestObject.userAgent)
| extend SourceIP = tostring(RequestObject.sourceIPs[0])
| extend Username = tostring(RequestObject.user.username)
| where Verb in ("create", "get")
| where RequestURI has "/exec"
| extend PodName = extract(@"/pods/([^/]+)/exec", 1, RequestURI)
| extend Namespace = extract(@"namespaces/([^/]+)/", 1, RequestURI)
| extend ResourceId = tostring(_ResourceId), AuditId = tostring(RequestObject.auditID)
| extend SourceEventId = iff(isnotempty(AuditId), AuditId, tostring(new_guid()))
| summarize arg_max(TimeGenerated, *) by ResourceId, SourceEventId
| extend AccountName = extract(@"^([^@]+)@[^@]+$", 1, Username), AccountSuffix = extract(@"^[^@]+@([^@]+)$", 1, Username)
| project TimeGenerated, ResourceId, SourceEventId, Username, AccountName, AccountSuffix, SourceIP,
    PodName, Namespace, UserAgent, RequestURI
'@
            tactics  = @('Execution')
            techniques = @('T1609')
        }
    )

    function Read-OwnedRule($rule) {
        $actual = Invoke-AzJson -Arguments @('rest','--method','GET','--url',$rule.url,'--only-show-errors','--output','json') -NotFoundIsNull
        if ($null -eq $actual) { return $null }
        if ($actual.name -ine $rule.id -or $actual.kind -cne 'Scheduled' -or
            $actual.properties.displayName -isnot [string] -or
            $actual.properties.displayName -cnotin @($rule.name, $rule.legacyName) -or
            $actual.properties.description -isnot [string] -or
            $actual.properties.description -cnotmatch [regex]::Escape("[Owner: $ownerToken]") -or
            $actual.properties.enabled -isnot [bool]) {
            throw 'Refusing to overwrite a Sentinel rule with unverified ownership or enabled state.'
        }
        return $actual
    }

    $listedRules = [Collections.Generic.List[object]]::new()
    $seenPages = [Collections.Generic.HashSet[string]]::new()
    $pageUrl = "$baseUrl" + "?api-version=$apiVersion"
    while ($pageUrl) {
        if ($seenPages.Count -ge 100 -or -not $seenPages.Add($pageUrl) -or
            -not $pageUrl.StartsWith("$baseUrl" + '?', [StringComparison]::OrdinalIgnoreCase) -or
            $pageUrl -match '[\s#\\]' -or $pageUrl -notmatch "(?:\?|&)api-version=$([regex]::Escape($apiVersion))(?:&|$)") {
            throw 'Unsafe, repeated or excessive Sentinel rule continuation.'
        }
        $page = Invoke-AzJson -Arguments @('rest','--method','GET','--url',$pageUrl,'--only-show-errors','--output','json')
        if ($page.value -isnot [array] -or ($null -ne $page.nextLink -and $page.nextLink -isnot [string])) {
            throw 'Incomplete Sentinel rule inventory.'
        }
        foreach ($item in $page.value) {
            if (-not $item.name -or -not $item.properties.displayName) { throw 'Malformed Sentinel rule inventory.' }
            $listedRules.Add($item)
        }
        $pageUrl = $page.nextLink
    }
    foreach ($rule in $rules) {
        $manifestRule = @($state.sentinelRules | Where-Object slug -eq $rule.slug)
        if ($manifestRule.Count -ne 1) {
            throw "Ownership manifest has no unique Sentinel rule ID for '$($rule.slug)'."
        }
        $ruleId = [string]$manifestRule[0].id
        $ruleUrl = "$baseUrl/${ruleId}?api-version=$apiVersion"
        $rule['id'] = $ruleId
        $rule['url'] = $ruleUrl
        $exactRule = Read-OwnedRule $rule
        $rule.previous = $exactRule
        $rule.enabled = [bool]($EnableSentinelRules -or ($exactRule -and $exactRule.properties.enabled))
        $nameCollisions = @($listedRules | Where-Object {
            $_.properties.displayName -eq $rule.name -and $_.name -ne $ruleId
        })
        if ($nameCollisions.Count -gt 0) {
            throw "Refusing to deploy '$($rule.name)': another rule already uses that display name."
        }
    }

    # Revisions before August 13, 2026 created a gated-deployment rule by
    # guessing at a SecurityAlert schema Microsoft does not document. Retire
    # only the exact manifest-owned legacy rule; a missing resource is already
    # the desired state, while any ownership mismatch fails closed.
    $legacyGatedManifestRules = @($state.sentinelRules | Where-Object slug -eq 'gated-deployment-block')
    if ($legacyGatedManifestRules.Count -gt 1) {
        throw 'Ownership manifest contains multiple legacy gated-deployment rule IDs.'
    }
    $legacyGatedRule = $null
    $legacyGatedRuleUrl = $null
    if ($legacyGatedManifestRules.Count -eq 1) {
        $legacyGatedRuleId = [string]$legacyGatedManifestRules[0].id
        $legacyGatedRuleUrl = "$baseUrl/${legacyGatedRuleId}?api-version=$apiVersion"
        $legacyGatedRule = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $legacyGatedRuleUrl, '--only-show-errors', '--output', 'json') -NotFoundIsNull
        if ($legacyGatedRule -and (
            $legacyGatedRule.properties.displayName -ne 'LAB - Vulnerable Image Deployment Attempted' -or
            $legacyGatedRule.properties.description -notmatch [regex]::Escape("[Owner: $ownerToken]")
        )) {
            throw "Refusing to delete legacy Sentinel rule '$legacyGatedRuleId': provenance does not match."
        }
    }

    $existingConnector = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $connectorUrl, '--only-show-errors', '--output', 'json') -NotFoundIsNull
    if ($existingConnector -and (
        $existingConnector.kind -ne 'AzureSecurityCenter' -or
        [string]$existingConnector.properties.subscriptionId -ne $subscriptionId -or
        [string]$existingConnector.properties.dataTypes.alerts.state -ne 'Enabled'
    )) {
        throw 'The deterministic Defender for Cloud connector ID is occupied by an incompatible resource.'
    }

    Write-Host "`n[7/7] Preflighting Sentinel workbook..." -ForegroundColor Yellow
    $workbookPath = Join-Path $LabRoot 'workbook/container-runtime-workbook.json'
    if (-not (Test-Path -LiteralPath $workbookPath -PathType Leaf)) {
        throw "Workbook template is missing: $workbookPath"
    }
    $workbookContent = Get-Content -LiteralPath $workbookPath -Raw
    $workbookDisplayName = 'Container Runtime Security Dashboard'
    $workbookId = [string]$state.sentinelWorkbookId
    $workbookUrl = "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/workbooks/${workbookId}?api-version=2022-04-01"
    $existingWorkbook = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $workbookUrl, '--only-show-errors', '--output', 'json') -NotFoundIsNull
    if ($existingWorkbook -and (
        $existingWorkbook.properties.displayName -ne $workbookDisplayName -or
        [string]$existingWorkbook.tags.$OwnershipTagName -ne $ownerToken
    )) {
        throw "Refusing to overwrite workbook '$workbookId': provenance does not match."
    }
    $listedWorkbooks = @(Invoke-AzJson -Arguments @(
        'resource', 'list', '--resource-group', $ResourceGroup,
        '--subscription', $subscriptionId,
        '--resource-type', 'Microsoft.Insights/workbooks', '--output', 'json'
    ))
    $workbookCollisions = @($listedWorkbooks | Where-Object {
        $_.name -ne $workbookId -and $_.tags.'hidden-title' -eq $workbookDisplayName
    })
    if ($workbookCollisions.Count -gt 0) {
        throw "Refusing to deploy workbook: another resource already uses '$workbookDisplayName'."
    }

    $legacyManifestCanBeRemoved = $legacyGatedManifestRules.Count -eq 1 -and -not $legacyGatedRule
    if ($legacyGatedRule -and $PSCmdlet.ShouldProcess(
        'LAB - Vulnerable Image Deployment Attempted',
        'Delete exact owned legacy rule with undocumented gated-deployment alert schema'
    )) {
        az rest --method DELETE --url $legacyGatedRuleUrl --output none 2>$null
        Assert-LastExitCode -Action 'Legacy gated-deployment Sentinel rule removal'
        $legacyManifestCanBeRemoved = $true
        Write-Host '  Deprecated gated-deployment Sentinel rule: Removed' -ForegroundColor Green
    }
    elseif ($legacyGatedRule) { throw 'Legacy rule removal declined. Deployment incomplete.' }
    if ($legacyManifestCanBeRemoved) {
        $state.sentinelRules = @($state.sentinelRules | Where-Object slug -ne 'gated-deployment-block')
        Write-LabState -State $state
    }

    if (-not $existingConnector -and $PSCmdlet.ShouldProcess('Defender for Cloud data connector', 'Create exact compatible Sentinel data connector')) {
        $null = Invoke-AzPutJson -Url $connectorUrl -Body $connectorBody -Action 'Defender for Cloud data-connector deployment'
        Write-Host '  Defender for Cloud data connector: Created' -ForegroundColor Green
    }
    elseif ($existingConnector) {
        Write-Host '  Defender for Cloud data connector: Reused without overwrite' -ForegroundColor Green
    }

    else { throw 'Connector creation declined. Deployment incomplete.' }
    foreach ($rule in $rules) {
        $mappings = @(
            @{ entityType='AzureResource'; fieldMappings=@(@{ identifier='ResourceId'; columnName='ResourceId' }) }
        )
        if ($rule.slug -eq 'kubectl-exec') {
            $mappings += @(
                @{ entityType='IP'; fieldMappings=@(@{ identifier='Address'; columnName='SourceIP' }) }
                @{ entityType='Account'; fieldMappings=@(
                    @{ identifier='Name'; columnName='AccountName' }
                    @{ identifier='UPNSuffix'; columnName='AccountSuffix' }
                ) }
            )
        }
        $body = @{
            kind       = 'Scheduled'
            properties = @{
                displayName          = $rule.name
                description          = "AKS Runtime Security Lab - $($rule.name)`n`n[Owner: $ownerToken]"
                severity             = $rule.severity
                enabled              = $rule.enabled
                entityMappings       = $mappings
                customDetails        = @{ SourceEventId = 'SourceEventId' }
                eventGroupingSettings = @{ aggregationKind = 'AlertPerResult' }
                incidentConfiguration = @{
                    createIncident = $true
                    groupingConfiguration = @{
                        enabled = $true
                        reopenClosedIncident = $false
                        lookbackDuration = 'PT15M'
                        matchingMethod = 'Selected'
                        groupByEntities = @('AzureResource')
                        groupByCustomDetails = @('SourceEventId')
                    }
                }
                query                = $rule.query
                queryFrequency       = 'PT5M'
                queryPeriod          = 'PT1H'
                triggerOperator      = 'GreaterThan'
                triggerThreshold     = 0
                suppressionEnabled   = $false
                suppressionDuration  = 'PT5H'
                tactics              = $rule.tactics
                techniques           = $rule.techniques
            }
        } | ConvertTo-Json -Depth 10

        if ($PSCmdlet.ShouldProcess($rule.name, 'Create or update exact owned Sentinel analytics rule')) {
            $latest = Read-OwnedRule $rule
            if ([bool]$latest -ne [bool]$rule.previous -or ($latest -and
                ($latest.properties.enabled -ne $rule.previous.properties.enabled -or $latest.etag -cne $rule.previous.etag))) {
                throw 'Sentinel rule changed during confirmation. Reconcile before retrying.'
            }
            $null = Invoke-AzPutJson -Url $rule.url -Body $body -Action "Sentinel rule deployment for $($rule.name)"
            $verified = Read-OwnedRule $rule
            if (-not $verified -or $verified.properties.enabled -ne $rule.enabled) {
                throw 'Sentinel rule enabled state could not be verified. Reconcile before retrying.'
            }
            Write-Host "  Rule: $($rule.name)" -ForegroundColor Green
        }
        else { throw 'Sentinel rule update declined. Deployment incomplete.' }
    }

    $workbookBody = @{
        location   = $Location
        kind       = 'shared'
        properties = @{
            displayName    = $workbookDisplayName
            category       = 'sentinel'
            sourceId       = $workspaceId
            serializedData = $workbookContent
        }
        tags = @{
            'hidden-title' = $workbookDisplayName
            $OwnershipTagName = $ownerToken
        }
    } | ConvertTo-Json -Depth 10

    if ($PSCmdlet.ShouldProcess($workbookDisplayName, 'Create or update exact owned workbook')) {
        $null = Invoke-AzPutJson -Url $workbookUrl -Body $workbookBody -Action 'Sentinel workbook deployment'
        Write-Host "  Workbook: $workbookDisplayName" -ForegroundColor Green
    }
    else { throw 'Workbook update declined. Deployment incomplete.' }
} else {
    Write-Host "`n[6/7] Skipping Sentinel rules (--SkipSentinel)." -ForegroundColor Gray
    Write-Host "[7/7] Skipping workbook (--SkipSentinel)." -ForegroundColor Gray
}

# ---------- Summary ----------
$script:PricingRollbackContext = $null
$sentinelSummary = if ($SkipSentinel) {
    'Skipped by request'
}
elseif (@($rules | Where-Object enabled).Count -eq 3) {
    '3 enabled owned analytics rules + 1 owned workbook'
}
elseif (@($rules | Where-Object enabled).Count) {
    "$(@($rules | Where-Object enabled).Count) of 3 owned analytics rules enabled + 1 owned workbook"
}
else {
    '3 disabled owned analytics rules + 1 owned workbook (review before enabling)'
}
$sensorSummary = if ($sensorChartVersion) {
    "Helm chart $sensorChartVersion (anti-malware collector enabled)"
}
else {
    'Helm step was not run'
}
Write-Host "`n=== Deployment Complete ===" -ForegroundColor Green
Write-Host @"

Resources deployed:
  - AKS Cluster:    $clusterName (Kubernetes $resolvedVersion, 1 node, Standard_D4s_v3)
  - Defender:       Defender for Containers enabled (with AntiMalware extension)
  - Sensor:         $sensorSummary
  - Workspace:      $WorkspaceName (Sentinel and Kubernetes audit logs)
  - Sentinel:       $sentinelSummary

IMPORTANT - Manual step required:
  Configure binary drift policy in the Azure portal:
  Defender for Cloud > Environment Settings > Containers drift policy
  Change default from "Ignore drift detection" to "Drift detection alert"
  (No REST API exists for this setting)

  Configure gated deployment under Environment Settings > Security rules.
  Start in Audit, verify prerequisites and decisions in Admission Monitoring,
  then use Deny only after validating the intended scope and thresholds.

Next steps:
  1. Configure drift and gated-deployment policies (see above)

  2. Verify Defender sensor:
     kubectl get pods -n mdc

  3. Run the test scenarios:
     ./scripts/Test-RuntimeSecurity.ps1

  4. View binary-drift and anti-malware alerts in Defender for Cloud:
     https://portal.azure.com/#view/Microsoft_Azure_Security/SecurityMenuBlade/~/SecurityAlerts

  5. Review gated-deployment decisions in Defender for Cloud Admission Monitoring.

  6. View Sentinel incidents:
     https://security.microsoft.com/sentinel-incidents

Cleanup:
  ./Deploy-Lab.ps1 -ProjectName '$ProjectName' -Destroy -WhatIf
  Review both inventories and shared settings before considering cleanup.

"@
