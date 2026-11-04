param(
    [string]$Server,
    [string]$User = "ubuntu",
    [string]$Key,
    [int]$Port = 22,
    [ValidateSet("safe","extended","sensitive")][string]$Profile = "safe",
    [int]$TestPort = 18080,
    [string]$Inventory,
    [string]$ReportDirectory = ".\test-results"
)

$ErrorActionPreference = 'Stop'
$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$RemoteScript = Join-Path $ScriptRoot 'scripts\test-linux.sh'
if (!(Test-Path $RemoteScript)) { throw "Missing $RemoteScript" }
New-Item -ItemType Directory -Force -Path $ReportDirectory | Out-Null

function Invoke-AgentTest {
    param([string]$HostName,[string]$SshUser,[string]$KeyPath,[int]$SshPort,[string]$TestProfile,[int]$LoopbackPort)
    if (!(Test-Path $KeyPath)) { throw "SSH key not found: $KeyPath" }
    $sshCommon = @('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$KeyPath)
    Write-Host "`n=== Testing $HostName ($TestProfile) ===" -ForegroundColor Cyan

    $runId = [Guid]::NewGuid().ToString("N")
    $remoteScriptPath = "/tmp/audit-agent-test-$runId.sh"
    $remoteReport = "/tmp/audit-agent-test-report-$runId.json"

    & scp @sshCommon -P $SshPort $RemoteScript "$SshUser@$HostName`:$remoteScriptPath" | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) { throw "Upload failed: $HostName" }

    $testExit = 1
    $localReport = $null
    try {
        # Stream remote output to the console without leaking it into the function return value.
        & ssh @sshCommon -p $SshPort "$SshUser@$HostName" "sudo bash $remoteScriptPath --profile $TestProfile --port $LoopbackPort --report $remoteReport" |
            ForEach-Object { Write-Host $_ }
        $testExit = $LASTEXITCODE

        $safeName = ($HostName -replace '[^A-Za-z0-9_.-]','_')
        $localReport = Join-Path $ReportDirectory "$safeName.json"

        $reportJson = (& ssh @sshCommon -p $SshPort "$SshUser@$HostName" "sudo cat $remoteReport") -join "`n"
        if ($LASTEXITCODE -eq 0 -and $reportJson) {
            $reportJson | Set-Content -Path $localReport -Encoding UTF8
            Write-Host "Report saved: $localReport" -ForegroundColor DarkGray

            try {
                $report = $reportJson | ConvertFrom-Json
                Write-Host "`n--- Test results ($HostName) ---" -ForegroundColor Cyan
                $report.tests | Select-Object name,state,detail | Format-Table -AutoSize | Out-String | Write-Host
                Write-Host ("PASS={0} FAIL={1} WARN={2} SKIP={3}" -f $report.summary.pass,$report.summary.fail,$report.summary.warn,$report.summary.skip)
                if ([int]$report.summary.fail -gt 0) { $testExit = 1 }
            }
            catch {
                Write-Warning "Could not parse JSON report from $HostName`: $($_.Exception.Message)"
                $testExit = 1
            }
        } else {
            Write-Warning "Could not retrieve JSON report from $HostName"
            $testExit = 1
        }
    }
    finally {
        & ssh @sshCommon -p $SshPort "$SshUser@$HostName" "sudo rm -f $remoteReport; rm -f $remoteScriptPath" 2>$null | Out-Null
    }

    if ($testExit -ne 0) {
        Write-Warning "Acceptance tests reported failures on $HostName"
        return [bool]$false
    }
    return [bool]$true
}

$targets = @()
if ($Inventory) {
    if (!(Test-Path $Inventory)) { throw "Inventory not found: $Inventory" }
    $targets = Get-Content $Inventory -Raw | ConvertFrom-Json
} else {
    if (!$Server) { $Server = Read-Host 'Server/IP' }
    if (!$User) { $User = Read-Host 'SSH user' }
    if (!$Key) { $Key = Read-Host 'Path to SSH private key' }
    $targets = @([pscustomobject]@{server=$Server;user=$User;key=$Key;port=$Port;test_port=$TestPort})
}

$ok=0; $failed=0
foreach ($t in $targets) {
    $p = if ($t.port) { [int]$t.port } else { 22 }
    $tp = if ($t.test_port) { [int]$t.test_port } else { $TestPort }
    $u = if ($t.user) { [string]$t.user } else { 'ubuntu' }
    try {
        $result = Invoke-AgentTest -HostName ([string]$t.server) -SshUser $u -KeyPath ([string]$t.key) -SshPort $p -TestProfile $Profile -LoopbackPort $tp
        if ($result -eq $true) { $ok++ } else { $failed++ }
    } catch { Write-Warning $_; $failed++ }
}
Write-Host "`n=== Fleet summary ===" -ForegroundColor Cyan
Write-Host "PASS hosts: $ok   FAIL hosts: $failed"
if ($failed -gt 0) { exit 1 }
