param(
    [Parameter(Mandatory=$true)][string]$HubServer,
    [string]$HubUser = "ubuntu",
    [Parameter(Mandatory=$true)][string]$HubKey,
    [int]$HubPort = 22,
    [Parameter(Mandatory=$true)][string]$AgentServer,
    [string]$AgentUser = "ubuntu",
    [Parameter(Mandatory=$true)][string]$AgentKey,
    [int]$AgentPort = 22,
    [Parameter(Mandatory=$true)][string]$EnrollmentToken
)
$ErrorActionPreference = 'Stop'
if($EnrollmentToken.Contains("'")) { throw "Enrollment token may not contain a single quote" }

$hubCommon=@('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$HubKey)
$agentCommon=@('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$AgentKey)

$metadataCmd = @'
set -e
HOSTNAME_VALUE="$(hostname -f 2>/dev/null || hostname)"
PRIVATE_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
PUBLIC_IP=""
CLOUD_PROVIDER=""
CLOUD_INSTANCE_ID=""
IMDS_TOKEN="$(curl -fsS --max-time 1 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token 2>/dev/null || true)"
if [ -n "$IMDS_TOKEN" ]; then
  CLOUD_PROVIDER="aws"
  CLOUD_INSTANCE_ID="$(curl -fsS --max-time 1 -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null || true)"
  PUBLIC_IP="$(curl -fsS --max-time 1 -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)"
fi
python3 -c 'import json,sys; print(json.dumps({"hostname":sys.argv[1],"private_ip":sys.argv[2],"public_ip":sys.argv[3],"cloud_provider":sys.argv[4],"cloud_instance_id":sys.argv[5]}))' "$HOSTNAME_VALUE" "$PRIVATE_IP" "$PUBLIC_IP" "$CLOUD_PROVIDER" "$CLOUD_INSTANCE_ID"
'@
$metadataRaw = $metadataCmd | & ssh @agentCommon -p $AgentPort "$AgentUser@$AgentServer" "bash -s"
$metadata = ($metadataRaw -join "`n").Trim()
if($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($metadata)) { throw "Failed to collect remote agent metadata" }
$metaObj = $metadata | ConvertFrom-Json
$payloadObj = [ordered]@{
    token = $EnrollmentToken
    hostname = ([string]$metaObj.hostname).Trim()
    private_ip = ([string]$metaObj.private_ip).Trim()
    public_ip = ([string]$metaObj.public_ip).Trim()
    cloud_provider = ([string]$metaObj.cloud_provider).Trim()
    cloud_instance_id = ([string]$metaObj.cloud_instance_id).Trim()
}
$payload = $payloadObj | ConvertTo-Json -Compress

# Send the JSON body directly to curl on the Hub. Avoid bash -s here: Windows
# CRLF line endings can otherwise become part of the URL token.
$curlCmd = "curl -fsS -H 'Content-Type: application/json' --data-binary @- 'http://127.0.0.1:8080/api/v1/enroll'"
$responseRaw = $payload | & ssh @hubCommon -p $HubPort "$HubUser@$HubServer" $curlCmd
$response = ($responseRaw -join "`n").Trim()
if($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($response)) { throw "Hub enrollment redemption failed" }
$enrolled = $response | ConvertFrom-Json
$agentId = [string]$enrolled.agent_id
$agentSecret = [string]$enrolled.agent_secret
if([string]::IsNullOrWhiteSpace($agentId) -or [string]::IsNullOrWhiteSpace($agentSecret)) { throw "Hub enrollment response is incomplete" }
if($agentId -notmatch '^[A-Za-z0-9._-]+$') { throw "Invalid agent_id returned by Hub" }
if($agentSecret.Contains("'")) { throw "Invalid agent_secret returned by Hub" }

$agentIdB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($agentId))
$agentSecretB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($agentSecret))
$installIdentity = @"
set -e
ENV_FILE=/etc/audit-agent/environment
[ -f "`$ENV_FILE" ] || { echo 'missing /etc/audit-agent/environment' >&2; exit 1; }
AGENT_ID=`$(printf '%s' '$agentIdB64' | base64 -d)
AGENT_SECRET=`$(printf '%s' '$agentSecretB64' | base64 -d)

# Rewrite the protected environment atomically inside /etc/audit-agent.
# Do not create a user-owned temp file in /tmp: fs.protected_regular may
# prevent root tools from reopening it on hardened Ubuntu systems.
sudo env AGENT_ID="`$AGENT_ID" AGENT_SECRET="`$AGENT_SECRET" python3 -c 'import os,pathlib,tempfile; p=pathlib.Path("/etc/audit-agent/environment"); lines=p.read_text().splitlines(); lines=[x for x in lines if not x.startswith(("AUDIT_AGENT_ID=","AUDIT_AGENT_TOKEN="))]; lines += ["AUDIT_AGENT_ID="+os.environ["AGENT_ID"], "AUDIT_AGENT_TOKEN="+os.environ["AGENT_SECRET"]]; fd,tmp=tempfile.mkstemp(prefix=".environment.",dir=str(p.parent),text=True); os.write(fd,("\n".join(lines)+"\n").encode()); os.close(fd); os.chmod(tmp,0o640); os.replace(tmp,p)'
sudo chown root:audit-agent "`$ENV_FILE"
sudo chmod 0640 "`$ENV_FILE"
sudo systemctl restart audit-agent-publisher.service 2>/dev/null || true

# auditctl expects AUDIT_AGENT_DB and related settings in its process
# environment, so load the installed environment before validation.
sudo sh -c 'set -a; . /etc/audit-agent/environment; set +a; exec /usr/local/bin/auditctl status'
"@
$installIdentity | & ssh @agentCommon -p $AgentPort "$AgentUser@$AgentServer" "bash -s"
if($LASTEXITCODE -ne 0) { throw "Failed to install enrolled identity on remote agent" }

Write-Host "Remote enrollment complete" -ForegroundColor Green
Write-Host "display_name=$($enrolled.display_name)"
Write-Host "agent_id=$agentId"
Write-Host "Next: run Provision-RemoteAgentMTLS.ps1 for this agent."
