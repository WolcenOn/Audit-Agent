param(
    [Parameter(Mandatory=$true)][string]$HubServer,
    [string]$HubUser = "ubuntu",
    [Parameter(Mandatory=$true)][string]$HubKey,
    [int]$HubPort = 22,
    [Parameter(Mandatory=$true)][string]$AgentServer,
    [string]$AgentUser = "ubuntu",
    [Parameter(Mandatory=$true)][string]$AgentKey,
    [int]$AgentPort = 22,
    [Parameter(Mandatory=$true)][string]$BrokerHost
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$signScript=Join-Path $root 'scripts\sign-agent-csr.sh'
$tmp=Join-Path ([IO.Path]::GetTempPath()) ("audit-agent-mtls-"+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $hubCommon=@('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$HubKey)
    $agentCommon=@('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$AgentKey)
    $agentId=(& ssh @agentCommon -p $AgentPort "$AgentUser@$AgentServer" "sudo sed -n 's/^AUDIT_AGENT_ID=//p' /etc/audit-agent/environment | head -n1").Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($agentId)) { throw "Remote agent is not enrolled" }
    if ($agentId -notmatch '^[A-Za-z0-9._-]+$') { throw "Invalid enrolled agent_id: $agentId" }
    Write-Host "Provisioning mTLS for agent_id=$agentId"

    # Private key is generated on the agent and never leaves it.
    $mkCsr = "set -e; sudo install -d -m 0750 -o audit-agent -g audit-agent /etc/audit-agent/credentials; sudo -u audit-agent openssl genrsa -out /etc/audit-agent/credentials/client.key 3072 >/dev/null 2>&1; sudo chmod 0600 /etc/audit-agent/credentials/client.key; sudo -u audit-agent openssl req -new -sha256 -key /etc/audit-agent/credentials/client.key -subj '/CN=$agentId' -out /tmp/audit-agent-$agentId.csr"
    & ssh @agentCommon -p $AgentPort "$AgentUser@$AgentServer" $mkCsr
    if ($LASTEXITCODE -ne 0) { throw "Failed to generate agent CSR" }

    $csr=Join-Path $tmp 'client.csr'
    (& ssh @agentCommon -p $AgentPort "$AgentUser@$AgentServer" "sudo cat /tmp/audit-agent-$agentId.csr") | Set-Content -Path $csr -Encoding ascii
    if ($LASTEXITCODE -ne 0) { throw "Failed to retrieve CSR" }

    $hubStage="/tmp/audit-mtls-$agentId"
    & ssh @hubCommon -p $HubPort "$HubUser@$HubServer" "rm -rf '$hubStage' && mkdir -p '$hubStage'"
    if ($LASTEXITCODE -ne 0) { throw "Failed to create Hub staging directory" }
    & scp @hubCommon -P $HubPort $csr "$HubUser@$HubServer`:$hubStage/client.csr"
    if ($LASTEXITCODE -ne 0) { throw "Failed to upload CSR to Hub" }
    & scp @hubCommon -P $HubPort $signScript "$HubUser@$HubServer`:$hubStage/sign-agent-csr.sh"
    if ($LASTEXITCODE -ne 0) { throw "Failed to upload signing helper" }
    & ssh @hubCommon -p $HubPort "$HubUser@$HubServer" "chmod +x '$hubStage/sign-agent-csr.sh' && sudo '$hubStage/sign-agent-csr.sh' '$hubStage/client.csr' '$hubStage/client.crt' '$agentId'"
    if ($LASTEXITCODE -ne 0) { throw "Hub failed to sign agent certificate" }

    $cert=Join-Path $tmp 'client.crt'; $ca=Join-Path $tmp 'ca.crt'
    (& ssh @hubCommon -p $HubPort "$HubUser@$HubServer" "sudo cat '$hubStage/client.crt'") | Set-Content -Path $cert -Encoding ascii
    if ($LASTEXITCODE -ne 0) { throw "Failed to retrieve client certificate" }
    (& ssh @hubCommon -p $HubPort "$HubUser@$HubServer" "sudo cat /etc/mosquitto/audit-pki/ca.crt") | Set-Content -Path $ca -Encoding ascii
    if ($LASTEXITCODE -ne 0) { throw "Failed to retrieve CA certificate" }

    & scp @agentCommon -P $AgentPort $cert "$AgentUser@$AgentServer`:/tmp/audit-agent-client.crt"
    if ($LASTEXITCODE -ne 0) { throw "Failed to upload client certificate" }
    & scp @agentCommon -P $AgentPort $ca "$AgentUser@$AgentServer`:/tmp/audit-agent-ca.crt"
    if ($LASTEXITCODE -ne 0) { throw "Failed to upload CA certificate" }

    if ($BrokerHost -notmatch '^[A-Za-z0-9._:-]+$') { throw "BrokerHost contains unsupported characters" }
    $mqttConfig = @(
        "AUDIT_AGENT_MQTT_ENABLED=true",
        "AUDIT_AGENT_MQTT_URL=tls://$BrokerHost`:8883",
        "AUDIT_AGENT_MQTT_CA=/etc/audit-agent/credentials/ca.crt",
        "AUDIT_AGENT_MQTT_CERT=/etc/audit-agent/credentials/client.crt",
        "AUDIT_AGENT_MQTT_KEY=/etc/audit-agent/credentials/client.key"
    ) -join "`n"
    $mqttConfig += "`n"
    $mqttConfigB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($mqttConfig))
    $configure = @"
set -e
sudo install -m 0644 -o root -g audit-agent /tmp/audit-agent-client.crt /etc/audit-agent/credentials/client.crt
sudo install -m 0644 -o root -g audit-agent /tmp/audit-agent-ca.crt /etc/audit-agent/credentials/ca.crt
sudo chown audit-agent:audit-agent /etc/audit-agent/credentials/client.key
sudo chmod 0600 /etc/audit-agent/credentials/client.key
sudo cp /etc/audit-agent/environment /etc/audit-agent/environment.bak
sudo sed -i -E '/^(AUDIT_AGENT_MQTT_ENABLED|AUDIT_AGENT_MQTT_URL|AUDIT_AGENT_MQTT_CA|AUDIT_AGENT_MQTT_CERT|AUDIT_AGENT_MQTT_KEY)=/d' /etc/audit-agent/environment
printf '%s' '$mqttConfigB64' | base64 -d | sudo tee -a /etc/audit-agent/environment >/dev/null
sudo rm -f /tmp/audit-agent-client.crt /tmp/audit-agent-ca.crt /tmp/audit-agent-$agentId.csr
sudo chown root:audit-agent /etc/audit-agent/environment
sudo chmod 0640 /etc/audit-agent/environment
sudo systemctl restart audit-agent-publisher.service
sleep 3
sudo systemctl is-active --quiet audit-agent-publisher.service
sudo auditctl status
"@
    & ssh @agentCommon -p $AgentPort "$AgentUser@$AgentServer" $configure
    if ($LASTEXITCODE -ne 0) { throw "Failed to configure remote agent MQTT mTLS" }
    & ssh @hubCommon -p $HubPort "$HubUser@$HubServer" "rm -rf '$hubStage'"
    Write-Host "Remote agent $agentId now targets tls://$BrokerHost`:8883 with mTLS." -ForegroundColor Green
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
