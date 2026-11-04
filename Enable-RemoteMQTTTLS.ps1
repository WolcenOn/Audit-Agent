param(
    [Parameter(Mandatory=$true)][string]$Server,
    [string]$User = "ubuntu",
    [Parameter(Mandatory=$true)][string]$Key,
    [int]$Port = 22,
    [Parameter(Mandatory=$true)][string]$BrokerHost
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$local=Join-Path $root 'scripts\enable-remote-mqtt-tls.sh'
$remote='/tmp/enable-audit-remote-mqtt-tls.sh'
$common=@('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$Key)
& scp @common -P $Port $local "$User@$Server`:$remote"
if ($LASTEXITCODE -ne 0) { throw "Remote MQTT TLS helper upload failed" }
if ($BrokerHost.Contains("'")) { throw "BrokerHost may not contain a single quote" }
& ssh @common -p $Port "$User@$Server" "chmod +x $remote && sudo $remote '$BrokerHost'; rc=`$?; rm -f $remote; exit `$rc"
if ($LASTEXITCODE -ne 0) { throw "Remote MQTT TLS enablement failed" }
Write-Host "Remote MQTT mTLS enabled on $BrokerHost`:8883" -ForegroundColor Green
Write-Host "AWS: allow inbound TCP/8883 to this broker from your agent networks; do not expose 1883 or 8080."
