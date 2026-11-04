param(
 [Parameter(Mandatory=$true)][string]$Server,
 [string]$User="ubuntu",
 [Parameter(Mandatory=$true)][string]$Key,
 [Parameter(Mandatory=$true)][string]$Username,
 [ValidateSet("admin","viewer")][string]$Role="viewer",
 [int]$Port=22
)
$ErrorActionPreference="Stop"
if($Username -notmatch '^[A-Za-z0-9._-]+$'){throw "Username may contain only letters, numbers, dot, underscore and hyphen"}
$secure=Read-Host "Password for Hub user '$Username' (minimum 12 characters)" -AsSecureString
$ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
if($password.Length -lt 12){throw "Password must be at least 12 characters"}
$pwB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($password))
$password=$null
$ssh=@("-i",$Key,"-p",$Port,"-o","StrictHostKeyChecking=accept-new","$User@$Server")
$cmd="printf '%s' '$pwB64' | base64 -d | sudo -u audit-hub env AUDIT_HUB_DB=/var/lib/audit-hub/hub.db /opt/audit-hub/audit-hub user add --username '$Username' --role '$Role' --password-stdin"
& ssh @ssh $cmd
if($LASTEXITCODE -ne 0){throw "failed to configure Hub user"}
Write-Host "Hub user '$Username' configured with role '$Role'."
