param(
    [string]$GoArch = "amd64",
    [string]$Version = "1.7.3"
)
$ErrorActionPreference = "Stop"

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go no esta instalado o no esta en PATH. Instala Go 1.22+ para construir audit-hub."
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $root "src"
$bin = Join-Path $root "bin"
New-Item -ItemType Directory -Force -Path $bin | Out-Null

Push-Location $src
try {
    $env:GOTOOLCHAIN = "local"

    Write-Host "Resolving Go dependencies..."
    go mod tidy
    if ($LASTEXITCODE -ne 0) { throw "go mod tidy failed" }

    $env:GOOS = "linux"
    $env:GOARCH = $GoArch
    $env:CGO_ENABLED = "0"

    Write-Host "Building audit-hub linux/$GoArch..."
    go build -trimpath -ldflags "-s -w -X main.version=$Version" -o (Join-Path $bin "audit-hub-linux-$GoArch") ./cmd/audit-hub
    if ($LASTEXITCODE -ne 0) { throw "Hub build failed for $GoArch" }
}
finally {
    Pop-Location
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Remove-Item Env:GOTOOLCHAIN -ErrorAction SilentlyContinue
}

$artifact = Join-Path $bin "audit-hub-linux-$GoArch"
$hash = (Get-FileHash $artifact -Algorithm SHA256).Hash.ToLower()
"$hash  audit-hub-linux-$GoArch" | Set-Content -Encoding ascii "$artifact.sha256"
Write-Host "Built: bin/audit-hub-linux-$GoArch"
