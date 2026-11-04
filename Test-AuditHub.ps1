param([Parameter(Mandatory=$true)][string]$Server,[string]$User="ubuntu",[Parameter(Mandatory=$true)][string]$Key,[int]$Port=22)
$ErrorActionPreference="Stop"
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$ssh=@("-i",$Key,"-p",$Port,"-o","StrictHostKeyChecking=accept-new","$User@$Server")
$scp=@("-i",$Key,"-P",$Port,"-o","StrictHostKeyChecking=accept-new")
Write-Host "=== Audit Hub acceptance tests ==="
& scp @scp (Join-Path $root "scripts\test-hub-linux.sh") "$User@${Server}:/tmp/test-audit-hub.sh"
if($LASTEXITCODE -ne 0){throw "could not upload Hub test script"}
& ssh @ssh "sudo bash /tmp/test-audit-hub.sh"
if($LASTEXITCODE -ne 0){throw "Audit Hub acceptance tests failed"}
