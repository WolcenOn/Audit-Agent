param(
    [string]$Version = "1.7.3",
    [string]$SourceDir = "$PSScriptRoot\src",
    [string]$OutputDir = "$PSScriptRoot\dist"
)
$ErrorActionPreference = 'Stop'

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go no esta instalado o no esta en PATH. Instala Go 1.22+ o usa -BuildRemote al desplegar."
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$targets = @(
    @{GOOS='linux'; GOARCH='amd64'; Name='audit-agent-linux-amd64'},
    @{GOOS='linux'; GOARCH='arm64'; Name='audit-agent-linux-arm64'}
)

Push-Location $SourceDir
try {
    $env:GOTOOLCHAIN='local'
    go mod tidy
    foreach ($t in $targets) {
        Write-Host "Building $($t.GOOS)/$($t.GOARCH)..."
        $env:GOOS=$t.GOOS
        $env:GOARCH=$t.GOARCH
        $env:CGO_ENABLED='0'
        go build -trimpath -ldflags "-s -w -X main.version=$Version" -o (Join-Path $OutputDir $t.Name) ./cmd/audit-agent
        if ($LASTEXITCODE -ne 0) { throw "Build failed for $($t.GOARCH)" }
    }
}
finally {
    Pop-Location
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
}

Get-ChildItem $OutputDir -File | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    "$hash  $($_.Name)" | Set-Content -Encoding ascii "$($_.FullName).sha256"
}
Set-Content -Encoding ascii (Join-Path $OutputDir "VERSION") $Version
Write-Host "Build complete: $OutputDir"
