#Requires -Version 7.6
# Exercise native stderr/argument handling with PowerShell itself, never Azure.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '../scripts/Deploy-Lab.ps1'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
$function = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-AzJson' }, $false)
. ([scriptblock]::Create($function.Extent.Text))
$nativePowerShell = (Microsoft.PowerShell.Core\Get-Command pwsh -CommandType Application | Select-Object -First 1).Source
function Get-Command {
    param($Name, $ErrorAction)
    if ($Name -ne 'az') { throw 'Only the synthetic az command may be resolved in this test.' }
    return [pscustomobject]@{ CommandType = 'Application'; Source = $nativePowerShell }
}

$json = Invoke-AzJson -Arguments @('-NoProfile', '-Command', '[Console]::Error.WriteLine("nonfatal warning"); ''{"valid":true}''')
if ($json.valid -ne $true) { throw 'Native warning contaminated JSON stdout.' }
$argument = 'https://example.invalid/path?a=1&b=quoted-value'
$json = Invoke-AzJson -Arguments @('-NoProfile', '-CommandWithArgs', '$args[0] | ConvertTo-Json -Compress', $argument)
if ($json -cne $argument) { throw 'Native argument boundaries changed.' }
$missing = Invoke-AzJson -Arguments @('-NoProfile', '-Command', '[Console]::Error.WriteLine("ERROR: (ResourceNotFound) absent"); exit 3') -NotFoundIsNull
if ($null -ne $missing) { throw 'Exact provider not-found code did not normalize to null.' }
$missing = Invoke-AzJson -Arguments @('-NoProfile', '-Command', '[Console]::Error.WriteLine(''ERROR: Not Found({"error":{"code":"ResourceNotFound","message":"absent"}})''); exit 1') -NotFoundIsNull
if ($null -ne $missing) { throw 'Structured az rest not-found response did not normalize to null.' }
$refused = $false
try {
    Invoke-AzJson -Arguments @('-NoProfile', '-Command', '[Console]::Error.WriteLine(''ERROR: Forbidden({"error":{"code":"AuthorizationFailed","message":"404 ResourceNotFound"}})''); exit 1') -NotFoundIsNull
}
catch { $refused = $true }
if (-not $refused) { throw 'Provider message text was mistaken for a not-found status.' }
$caught = $null
try {
    Invoke-AzJson -Arguments @('-NoProfile', '-Command', '[Console]::Error.WriteLine("ERROR: (AuthorizationFailed) tracking-aa404c-secret"); exit 1') -NotFoundIsNull
}
catch { $caught = $_.Exception.Message }
if ($caught -notmatch 'AuthorizationFailed' -or $caught -match 'tracking|secret') { throw 'Failure classification lost the code or disclosed the response body.' }
# On Windows, az is a batch file: cmd.exe cuts a multi-line argument at its first line break.
# JSON bodies must go through a file and Invoke-AzJson, never through a direct az call.
$inlineBodies = @($ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'az' -and
        @($node.CommandElements | Where-Object { $_.Extent.Text -eq '--body' }).Count -gt 0
}, $true))
if ($inlineBodies.Count) {
    throw "Direct az calls pass an inline body at line $(@($inlineBodies.Extent.StartLineNumber) -join ', ')."
}
Write-Host 'PASS: native JSON stdout, stderr separation, argument boundaries, body files, and exact error classification.'
