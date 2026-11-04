param(
    [Parameter(Mandatory=$true)][string]$Server,
    [string]$User = "ubuntu",
    [Parameter(Mandatory=$true)][string]$Key,
    [int]$Port = 22
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$local=Join-Path $root 'scripts\install-lab-mqtt-broker.sh'
$remote='/tmp/install-audit-agent-lab-mqtt.sh'
$common=@('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$Key)
& scp @common -P $Port $local "$User@$Server`:$remote"
if ($LASTEXITCODE -ne 0) { throw "Lab MQTT helper upload failed" }
& ssh @common -p $Port "$User@$Server" "chmod +x $remote && sudo $remote; rc=`$?; rm -f $remote; exit `$rc"
if ($LASTEXITCODE -ne 0) { throw "Lab MQTT broker installation failed" }
