param(
    [Parameter(Mandatory=$true)][string]$AgentServer,
    [string]$AgentUser = "ubuntu",
    [Parameter(Mandatory=$true)][string]$AgentKey,
    [int]$AgentPort = 22,
    [Parameter(Mandatory=$true)][string]$BrokerHost
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$script=Join-Path $root 'scripts\test-remote-mqtt-tls.sh'
$common=@('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$AgentKey)
$agentId=(& ssh @common -p $AgentPort "$AgentUser@$AgentServer" "sudo sed -n 's/^AUDIT_AGENT_ID=//p' /etc/audit-agent/environment | head -n1").Trim()
if ([string]::IsNullOrWhiteSpace($agentId)) { throw "Agent is not enrolled" }
$remote='/tmp/test-audit-remote-mqtt-tls.sh'
& scp @common -P $AgentPort $script "$AgentUser@$AgentServer`:$remote"
if ($LASTEXITCODE -ne 0) { throw "Test helper upload failed" }
& ssh @common -p $AgentPort "$AgentUser@$AgentServer" "chmod +x $remote && sudo $remote '$agentId' '$BrokerHost'; rc=`$?; rm -f $remote; exit `$rc"
if ($LASTEXITCODE -ne 0) { throw "Remote MQTT TLS acceptance tests failed" }
