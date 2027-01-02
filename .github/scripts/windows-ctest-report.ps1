#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidateSet('Portable', 'Native')][string]$Suite
)

$ErrorActionPreference = 'Stop'
$expected = @('security.unit', 'security.negotiation')
if ($Suite -eq 'Native') {
    $expected += 'adc.identity', 'adc.authentication', 'adc.login', 'database.policy_polling.windows', 'logging.windows', 'maxmind.platform'
}

$report = [Xml.XmlDocument]::new()
$report.XmlResolver = $null
$settings = [Xml.XmlReaderSettings]::new()
$settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
$reader = [Xml.XmlReader]::Create((Get-Item -LiteralPath $Path).FullName, $settings)
try {
    $report.Load($reader)
} finally {
    $reader.Dispose()
}

$root = $report.SelectSingleNode('/testsuite')
if (!$root) { throw "Missing CTest testsuite in $Path" }
if ($root.GetAttribute('tests') -cne [string]$expected.Count) {
    throw "Expected $($expected.Count) $Suite CTest cases in $Path, got $($root.GetAttribute('tests'))"
}
if ($root.GetAttribute('failures') -cne '0' -or $root.GetAttribute('disabled') -cne '0' -or
    $root.GetAttribute('skipped') -cne '0') {
    throw "Failed or incomplete CTest suite in $Path"
}

$cases = $root.SelectNodes('testcase')
$passed = @($cases | Where-Object {
    $_.GetAttribute('status') -ceq 'run' -and !$_.SelectSingleNode('failure|error|skipped')
} | ForEach-Object { $_.GetAttribute('name') })
if ($cases.Count -ne $expected.Count -or $passed.Count -ne $expected.Count -or
    (Compare-Object -ReferenceObject $expected -DifferenceObject $passed -CaseSensitive)) {
    throw "Unexpected CTest results in $Path"
}
