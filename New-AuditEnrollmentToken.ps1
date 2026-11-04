param(
 [Parameter(Mandatory=$true)][string]$Server,
 [string]$User="ubuntu",
 [Parameter(Mandatory=$true)][string]$Key,
 [Parameter(Mandatory=$true)][string]$DisplayName,
 [int]$Port=22,
 [int]$TTLMinutes=15
)
$ErrorActionPreference="Stop"
$ssh=@("-i",$Key,"-p",$Port,"-o","StrictHostKeyChecking=accept-new","$User@$Server")
# v1.5 creates enrollment tokens through the local Hub CLI. This keeps the
# HTTP endpoint protected by admin authentication without exposing secrets.
$nameB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($DisplayName))
$cmd="name=`$(printf '%s' '$nameB64' | base64 -d); sudo -u audit-hub env AUDIT_HUB_DB=/var/lib/audit-hub/hub.db /opt/audit-hub/audit-hub enrollment-token create --display-name `"`$name`" --ttl-minutes $TTLMinutes"
$out=& ssh @ssh $cmd
if($LASTEXITCODE -ne 0){throw "failed to create enrollment token"}
$out
