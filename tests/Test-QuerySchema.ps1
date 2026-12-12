[CmdletBinding()]
param([Parameter(Mandatory)][string]$KustoAssembly)
$ErrorActionPreference = 'Stop'
Add-Type -Path $KustoAssembly
$alerts = [Kusto.Language.Symbols.TableSymbol]::new('SecurityAlert',
    '(TimeGenerated:datetime,ResourceId:string,SystemAlertId:string,AlertType:string,AlertName:string,Entities:string,ExtendedProperties:string,CompromisedEntity:string,AlertSeverity:string)', 'Alert fixture')
$audit = [Kusto.Language.Symbols.TableSymbol]::new('AzureDiagnostics',
    '(TimeGenerated:datetime,Category:string,log_s:string,_ResourceId:string)', 'Audit fixture')
$database = [Kusto.Language.Symbols.DatabaseSymbol]::new('Offline', [Kusto.Language.Symbols.Symbol[]]@($alerts,$audit))
$state = [Kusto.Language.GlobalState]::Default.WithDatabase($database)
$source = Get-Content (Join-Path $PSScriptRoot '../scripts/Deploy-Lab.ps1') -Raw
$queries = [regex]::Matches($source, "(?ms)query\s*=\s*@'\r?\n(.*?)\r?\n'@")
if ($queries.Count -ne 3) { throw 'Expected three deployed queries.' }
foreach ($match in $queries) {
    $query = $match.Groups[1].Value
    $code = [Kusto.Language.KustoCode]::ParseAndAnalyze($query, $state, [Kusto.Language.Utils.CancellationToken]::new())
    if (@($code.GetDiagnostics()).Count) {
        $code.GetDiagnostics() | Select-Object Code,Severity,Message | Format-Table
        throw 'Query binding failed.'
    }
    $fields = @('ResourceId','SourceEventId','Namespace')
    if ($query -match '^AzureDiagnostics') { $fields += @('AccountName','AccountSuffix','SourceIP') }
    foreach ($field in $fields) {
        $column = @($code.ResultType.Columns | Where-Object Name -CEQ $field)
        if ($column.Count -ne 1 -or $column[0].Type.Name -cne 'string') {
            throw "Missing or non-string mapping column: $field"
        }
    }
}
Write-Host 'PASS: all three scheduled queries bind against offline schemas and project the expected string columns.'
