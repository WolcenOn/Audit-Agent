param(
 [Parameter(Mandatory=$true)][string]$Server,
 [string]$User="ubuntu",
 [Parameter(Mandatory=$true)][string]$Key,
 [Parameter(Mandatory=$true)][string]$EnrollmentToken,
 [int]$Port=22,
 [string]$HubUrl="http://127.0.0.1:8080"
)
$ErrorActionPreference="Stop"
foreach($v in @($EnrollmentToken,$HubUrl)){if($v.Contains("'")){throw "Enrollment values may not contain a single quote"}}
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$ssh=@("-i",$Key,"-p",$Port,"-o","StrictHostKeyChecking=accept-new","$User@$Server")
$scp=@("-i",$Key,"-P",$Port,"-o","StrictHostKeyChecking=accept-new")
& scp @scp (Join-Path $root "scripts\enroll-agent-linux.sh") "$User@${Server}:/tmp/enroll-audit-agent.sh"
if($LASTEXITCODE -ne 0){throw "failed to upload enrollment helper"}
$cmd="sudo ENROLLMENT_TOKEN='$EnrollmentToken' HUB_URL='$HubUrl' bash /tmp/enroll-audit-agent.sh"
$out=& ssh @ssh $cmd
if($LASTEXITCODE -ne 0){throw "agent enrollment failed"}
$out
