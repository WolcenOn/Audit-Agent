param(
    [Parameter(Mandatory=$true)][string]$Server,
    [string]$User = "ubuntu",
    [Parameter(Mandatory=$true)][string]$Key,
    [int]$Port = 22,
    [int]$TestPort = 18080
)
$ErrorActionPreference='Stop'
$ssh = @('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$Key,'-p',"$Port")

Write-Host "Testing audit-agent on $Server using loopback tcp/$TestPort..." -ForegroundColor Cyan
$cmd = @"
set -e
command -v python3 >/dev/null
sudo auditctl scan >/dev/null
nohup python3 -m http.server $TestPort --bind 127.0.0.1 >/tmp/audit-agent-smoke-http.log 2>&1 &
`$pid=`$!
sleep 1
sudo auditctl scan
sudo kill `$pid
wait `$pid 2>/dev/null || true
sleep 1
sudo auditctl scan
echo '--- matching events ---'
sudo auditctl changes | grep -E 'PORT_(OPENED|CLOSED).*:$TestPort' | head -10
"@
& ssh @ssh "$User@$Server" $cmd
if ($LASTEXITCODE -ne 0) { throw "Smoke test failed" }
Write-Host "Smoke test completed." -ForegroundColor Green
