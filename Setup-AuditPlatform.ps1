$ErrorActionPreference="Stop"
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
function Ask([string]$Label,[string]$Default="") {
  $suffix=if($Default){" [$Default]"}else{""}
  $v=Read-Host "$Label$suffix"
  if([string]::IsNullOrWhiteSpace($v)){return $Default}
  return $v.Trim()
}
function Banner { Clear-Host; Write-Host "Audit Platform Setup v1.7" -ForegroundColor Cyan; Write-Host "" }
while($true){
  Banner
  Write-Host "1) Deploy / upgrade Hub"
  Write-Host "2) Create / update Hub user"
  Write-Host "3) Add remote Linux server (guided)"
  Write-Host "4) Show dashboard tunnel command"
  Write-Host "5) Exit"
  $choice=Read-Host "Select"
  switch($choice){
    '1' {
      $server=Ask 'Hub IP/hostname'; $user=Ask 'SSH user' 'ubuntu'; $key=Ask 'SSH private key path'
      & (Join-Path $root 'Deploy-AuditHub.ps1') -Server $server -User $user -Key $key -MqttUrl 'mqtt://127.0.0.1:1883'
      if($LASTEXITCODE -ne 0){throw 'Hub deployment failed'}
      Read-Host 'Press Enter'
    }
    '2' {
      $server=Ask 'Hub IP/hostname'; $user=Ask 'SSH user' 'ubuntu'; $key=Ask 'SSH private key path'; $name=Ask 'Dashboard username' 'admin'; $role=Ask 'Role (admin/viewer)' 'admin'
      & (Join-Path $root 'New-AuditHubUser.ps1') -Server $server -User $user -Key $key -Username $name -Role $role
      Read-Host 'Press Enter'
    }
    '3' {
      $hub=Ask 'Hub IP/hostname'; $hubUser=Ask 'Hub SSH user' 'ubuntu'; $hubKey=Ask 'Hub SSH private key path'
      $agent=Ask 'New server IP/hostname'; $agentUser=Ask 'Agent SSH user' 'ubuntu'; $agentKey=Ask 'Agent SSH private key path'; $display=Ask 'Display name for server'
      Write-Host "[1/4] Installing agent..." -ForegroundColor Cyan
      & (Join-Path $root 'Deploy-AuditAgent.ps1') -Server $agent -User $agentUser -Key $agentKey
      Write-Host "[2/4] Creating one-time enrollment token..." -ForegroundColor Cyan
      $tokenJson=& (Join-Path $root 'New-AuditEnrollmentToken.ps1') -Server $hub -User $hubUser -Key $hubKey -DisplayName $display
      $tok=($tokenJson | ConvertFrom-Json).enrollment_token
      if([string]::IsNullOrWhiteSpace($tok)){throw 'Could not obtain enrollment token'}
      Write-Host "[3/4] Enrolling stable identity..." -ForegroundColor Cyan
      & (Join-Path $root 'Enroll-RemoteAuditAgent.ps1') -HubServer $hub -HubUser $hubUser -HubKey $hubKey -AgentServer $agent -AgentUser $agentUser -AgentKey $agentKey -EnrollmentToken $tok
      Write-Host "[4/4] Provisioning MQTT mTLS..." -ForegroundColor Cyan
      & (Join-Path $root 'Provision-RemoteAgentMTLS.ps1') -HubServer $hub -HubKey $hubKey -AgentServer $agent -AgentKey $agentKey -BrokerHost $hub
      Write-Host "Server added successfully." -ForegroundColor Green
      Read-Host 'Press Enter'
    }
    '4' {
      $hub=Ask 'Hub IP/hostname'; $user=Ask 'SSH user' 'ubuntu'; $key=Ask 'SSH private key path'
      Write-Host "ssh -i `"$key`" -L 8080:127.0.0.1:8080 $user@$hub" -ForegroundColor Yellow
      Write-Host "Then open http://127.0.0.1:8080/"
      Read-Host 'Press Enter'
    }
    '5' { return }
    default { Start-Sleep -Milliseconds 700 }
  }
}
