param(
 [Parameter(Mandatory=$true)][string]$Server,
 [string]$User="ubuntu",
 [Parameter(Mandatory=$true)][string]$Key,
 [int]$Port=22,
 [string]$MqttUrl="mqtt://127.0.0.1:1883",
 [string]$Listen="127.0.0.1:8080",
 [string]$TopicPrefix="security"
)
$ErrorActionPreference="Stop"
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$bin=Join-Path $root "bin\audit-hub-linux-amd64"
# Always rebuild so a binary from an older toolkit version cannot be redeployed accidentally.
& (Join-Path $root "Build-AuditHub.ps1") -GoArch amd64 -Version "1.7.3"
if ($LASTEXITCODE -ne 0) { throw "Hub build failed" }
$ssh=@("-i",$Key,"-p",$Port,"-o","StrictHostKeyChecking=accept-new","$User@$Server")
$scp=@("-i",$Key,"-P",$Port,"-o","StrictHostKeyChecking=accept-new")
& scp @scp $bin "$User@${Server}:/tmp/audit-hub"
if ($LASTEXITCODE -ne 0){throw "scp hub failed"}
& scp @scp (Join-Path $root "scripts\install-hub-linux.sh") "$User@${Server}:/tmp/install-audit-hub.sh"
if ($LASTEXITCODE -ne 0){throw "scp installer failed"}
$cmd="sudo bash /tmp/install-audit-hub.sh /tmp/audit-hub '$MqttUrl' '$Listen' '$TopicPrefix'"
& ssh @ssh $cmd
if ($LASTEXITCODE -ne 0){throw "hub installation failed"}
$health = & ssh @ssh "curl -fsS http://127.0.0.1:8080/health"
if ($LASTEXITCODE -ne 0){throw "hub health check failed"}
try { $healthObj = $health | ConvertFrom-Json } catch { throw "hub health returned invalid JSON: $health" }
if ($healthObj.version -ne "1.7.3") { throw "hub version mismatch after deploy: expected 1.7.3, got $($healthObj.version)" }
Write-Host $health
Write-Host "Hub deployed. Use SSH tunnel: ssh -i `"$Key`" -L 8080:127.0.0.1:8080 $User@$Server"
