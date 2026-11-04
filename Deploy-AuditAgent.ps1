[CmdletBinding(DefaultParameterSetName='Single')]
param(
    [Parameter(ParameterSetName='Single')][string]$Server,
    [Parameter(ParameterSetName='Single')][string]$User,
    [Parameter(ParameterSetName='Single')][string]$Key,
    [Parameter(ParameterSetName='Single')][int]$Port = 22,
    [Parameter(ParameterSetName='Single')][string]$AgentId,
    [Parameter(ParameterSetName='Inventory', Mandatory=$true)][string]$Inventory,
    [string]$Version = "1.7.3",
    [string]$MqttUrl,
    [string]$MqttTopicPrefix = "security",
    [string]$MqttCA,
    [string]$MqttCert,
    [string]$MqttKey,
    [string]$ServiceExclude = "user@*.service,user-runtime-dir@*.service,packagekit.service,modprobe@*.service",
    [string]$ScanInterval = "5min",
    [switch]$NoBaseline,
    [switch]$BuildRemote
)
$ErrorActionPreference='Stop'

function Ask([string]$Message,[string]$Default='') {
    if ($Default) {
        $v = Read-Host "$Message [$Default]"
        if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
        return $v
    }
    return Read-Host $Message
}

function Invoke-Native([scriptblock]$Command, [string]$ErrorMessage) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$ErrorMessage (exit $LASTEXITCODE)" }
}

function Deploy-One($Target) {
    $hostName = [string]$Target.server
    $sshUser = [string]$Target.user
    $sshKey = [string]$Target.key
    $sshPort = if ($Target.port) { [int]$Target.port } else { 22 }
    $interval = if ($Target.scan_interval) { [string]$Target.scan_interval } else { $ScanInterval }
    $mqttUrl = if ($Target.mqtt_url) { [string]$Target.mqtt_url } else { $MqttUrl }
    $mqttPrefix = if ($Target.mqtt_topic_prefix) { [string]$Target.mqtt_topic_prefix } else { $MqttTopicPrefix }
    $mqttCA = if ($Target.mqtt_ca) { [string]$Target.mqtt_ca } else { $MqttCA }
    $mqttCert = if ($Target.mqtt_cert) { [string]$Target.mqtt_cert } else { $MqttCert }
    $mqttKey = if ($Target.mqtt_key) { [string]$Target.mqtt_key } else { $MqttKey }
    $serviceExclude = if ($Target.service_exclude) { [string]$Target.service_exclude } else { $ServiceExclude }

    Write-Host "`n=== $hostName ===" -ForegroundColor Cyan
    if (-not (Test-Path $sshKey)) { throw "SSH key not found: $sshKey" }

    $sshBase = @('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$sshKey,'-p',"$sshPort")
    $scpBase = @('-o','BatchMode=yes','-o','ConnectTimeout=10','-o','StrictHostKeyChecking=accept-new','-i',$sshKey,'-P',"$sshPort")

    Write-Host '[1/7] Testing SSH...'
    & ssh @sshBase "$sshUser@$hostName" 'printf SSH_OK'
    if ($LASTEXITCODE -ne 0) { throw "SSH failed for $hostName" }
    Write-Host ''

    Write-Host '[2/7] Detecting remote platform...'
    # Avoid printf format strings/pipes here: Windows OpenSSH re-serializes the
    # remote command line and can strip quoting around shell metacharacters.
    $detectCmd = 'set -e; . /etc/os-release; echo OS=${ID:-unknown}; echo ARCH=$(uname -m); echo HOSTNAME=$(hostname); if command -v sudo >/dev/null 2>&1; then echo SUDO=yes; else echo SUDO=no; fi; if command -v go >/dev/null 2>&1; then echo GO=yes; else echo GO=no; fi'
    $remote = @(& ssh @sshBase "$sshUser@$hostName" $detectCmd)
    if ($LASTEXITCODE -ne 0) { throw "Platform detection failed" }

    $remoteOS = (($remote | Where-Object { $_ -like 'OS=*' } | Select-Object -First 1) -replace '^OS=', '').Trim()
    $remoteArch = (($remote | Where-Object { $_ -like 'ARCH=*' } | Select-Object -First 1) -replace '^ARCH=', '').Trim()
    $remoteHasGo = (($remote | Where-Object { $_ -like 'GO=*' } | Select-Object -First 1) -replace '^GO=', '').Trim() -eq 'yes'
    $remoteHostname = (($remote | Where-Object { $_ -like 'HOSTNAME=*' } | Select-Object -First 1) -replace '^HOSTNAME=', '').Trim()
    if ([string]::IsNullOrWhiteSpace($remoteOS) -or [string]::IsNullOrWhiteSpace($remoteArch)) {
        throw "Could not parse remote platform information: $($remote -join '; ')"
    }

    $arch = switch -Regex ($remoteArch) { '^(x86_64|amd64)$' {'amd64'; break}; '^(aarch64|arm64)$' {'arm64'; break}; default { throw "Unsupported architecture: $remoteArch" } }
    $agentId = if ($Target.agent_id) { [string]$Target.agent_id } elseif ($AgentId) { $AgentId } elseif ($remoteHostname) { $remoteHostname } else { $hostName }
    if ($agentId -notmatch '^[A-Za-z0-9._-]+$') { throw "Invalid agent_id '$agentId'. Use only letters, numbers, dot, underscore and dash." }
    if ($interval -notmatch '^\d+(s|min|h|d)$') { throw "Invalid scan interval '$interval'. Examples: 30s, 5min, 1h." }
    Write-Host "Remote: OS=$remoteOS ARCH=$arch GO=$remoteHasGo AGENT_ID=$agentId"

    $stage="/tmp/audit-agent-deploy-$Version"
    & ssh @sshBase "$sshUser@$hostName" "rm -rf '$stage' && mkdir -p '$stage'"
    if ($LASTEXITCODE -ne 0) { throw "Could not create staging directory" }

    Write-Host '[3/7] Preparing artifact...'
    $bin = Join-Path $PSScriptRoot "dist\audit-agent-linux-$arch"
    $distVersionFile = Join-Path $PSScriptRoot "dist\VERSION"
    $useRemoteBuild = [bool]$BuildRemote

    if (Test-Path $bin) {
        $distVersion = if (Test-Path $distVersionFile) { (Get-Content $distVersionFile -Raw).Trim() } else { '' }
        if ($distVersion -ne $Version) {
            Write-Host "Ignoring stale prebuilt binary (dist version '$distVersion', requested '$Version')."
            Remove-Item $bin -Force
            Remove-Item "$bin.sha256" -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not (Test-Path $bin)) {
        if (-not $useRemoteBuild -and (Get-Command go -ErrorAction SilentlyContinue)) {
            Write-Host 'Binary missing; Go found locally, building release on Windows...'
            & (Join-Path $PSScriptRoot 'Build-AuditAgent.ps1') -Version $Version
            if ($LASTEXITCODE -ne 0) { throw 'Local build failed' }
        }
        elseif ($remoteHasGo) {
            $useRemoteBuild = $true
            Write-Host 'Binary missing; using automatic remote build (Go detected on server).'
        }
        else {
            throw 'No prebuilt binary was found and Go is unavailable both locally and on the remote host. Install Go locally, install Go 1.22+ on the server, or place a prebuilt binary in dist/.'
        }
    }

    Write-Host '[4/7] Uploading...'
    $installer=Join-Path $PSScriptRoot 'scripts\install-linux.sh'
    & scp @scpBase $installer "$sshUser@$hostName`:$stage/install-linux.sh"
    if ($LASTEXITCODE -ne 0) { throw 'Installer upload failed' }

    if (Test-Path $bin) {
        & scp @scpBase $bin "$sshUser@$hostName`:$stage/audit-agent-linux-$arch"
        if ($LASTEXITCODE -ne 0) { throw 'Binary upload failed' }
    } elseif ($useRemoteBuild) {
        & scp @scpBase -r (Join-Path $PSScriptRoot 'src') "$sshUser@$hostName`:$stage/src"
        if ($LASTEXITCODE -ne 0) { throw 'Source upload failed' }
        Write-Host '[5/7] Building on remote host...'
        $remoteBuild = "set -e; cd '$stage/src'; export GOTOOLCHAIN=local; go mod tidy; CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X main.version=$Version' -o '$stage/audit-agent-linux-$arch' ./cmd/audit-agent"
        & ssh @sshBase "$sshUser@$hostName" $remoteBuild
        if ($LASTEXITCODE -ne 0) { throw 'Remote build failed. Ensure Go 1.22+ is installed.' }
    }

    Write-Host '[5/7] Verifying uploaded artifact...'
    & ssh @sshBase "$sshUser@$hostName" "chmod +x '$stage/audit-agent-linux-$arch' '$stage/install-linux.sh'; '$stage/audit-agent-linux-$arch' version"
    if ($LASTEXITCODE -ne 0) { throw 'Uploaded binary validation failed' }

    Write-Host '[6/7] Installing...'
    $baseline = if ($NoBaseline) {'false'} else {'true'}
    $sudoPrefix = if ($sshUser -eq 'root') { '' } else { 'sudo ' }
    $mqttEnabled = if ([string]::IsNullOrWhiteSpace($mqttUrl)) { 'false' } else { 'true' }
    foreach ($v in @($mqttUrl,$mqttPrefix,$mqttCA,$mqttCert,$mqttKey,$serviceExclude)) { if ($v -and $v.Contains("'")) { throw "MQTT deployment values may not contain single quotes" } }
    $installCmd = "${sudoPrefix}VERSION='$Version' AGENT_ID='$agentId' STAGING_DIR='$stage' SCAN_INTERVAL='$interval' CREATE_BASELINE='$baseline' MQTT_ENABLED='$mqttEnabled' MQTT_URL='$mqttUrl' MQTT_TOPIC_PREFIX='$mqttPrefix' MQTT_CA='$mqttCA' MQTT_CERT='$mqttCert' MQTT_KEY='$mqttKey' SERVICE_EXCLUDE='$serviceExclude' bash '$stage/install-linux.sh'"
    & ssh @sshBase -t "$sshUser@$hostName" $installCmd
    if ($LASTEXITCODE -ne 0) { throw 'Remote installation failed' }

    Write-Host '[7/7] Final health check...'
    $mqttHealth = if ($mqttEnabled -eq 'true') { '; systemctl is-enabled audit-agent-publisher.service; systemctl is-active audit-agent-publisher.service' } else { '' }
    $healthCmd = if ($sshUser -eq 'root') { "auditctl status; systemctl is-enabled audit-agent.timer; systemctl is-active audit-agent.timer$mqttHealth" } else { "sudo auditctl status; sudo systemctl is-enabled audit-agent.timer; sudo systemctl is-active audit-agent.timer$mqttHealth" }
    & ssh @sshBase "$sshUser@$hostName" $healthCmd
    if ($LASTEXITCODE -ne 0) { throw 'Health check failed' }
    Write-Host "Deployment successful: $hostName" -ForegroundColor Green
}

if ($PSCmdlet.ParameterSetName -eq 'Inventory') {
    if (-not (Test-Path $Inventory)) { throw "Inventory not found: $Inventory" }
    $targets = Get-Content $Inventory -Raw | ConvertFrom-Json
    foreach ($t in $targets) {
        try { Deploy-One $t }
        catch { Write-Error "Deployment failed for $($t.server): $($_.Exception.Message)" }
    }
    exit
}

if (-not $Server) { $Server = Ask 'Server/IP' }
if (-not $User) { $User = Ask 'SSH user' 'ubuntu' }
if (-not $Key) { $Key = Ask 'Path to SSH private key' }
if (-not $PSBoundParameters.ContainsKey('Port')) { $Port = [int](Ask 'SSH port' '22') }

$target=[pscustomobject]@{server=$Server;user=$User;key=$Key;port=$Port;scan_interval=$ScanInterval;agent_id=$AgentId;mqtt_url=$MqttUrl;mqtt_topic_prefix=$MqttTopicPrefix;mqtt_ca=$MqttCA;mqtt_cert=$MqttCert;mqtt_key=$MqttKey;service_exclude=$ServiceExclude}
Deploy-One $target
