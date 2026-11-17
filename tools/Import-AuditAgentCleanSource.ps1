#requires -Version 5.1
<#
.SYNOPSIS
  Importa el ZIP saneado de Audit Agent v1.7.3 en la rama de bootstrap.
.EXAMPLE
  .\\tools\\Import-AuditAgentCleanSource.ps1 -Zip "$HOME\\Downloads\\Audit_Agent_importacion_saneada_v1.7.3.zip"
.EXAMPLE
  .\\tools\\Import-AuditAgentCleanSource.ps1 -Zip "$HOME\\Downloads\\Audit_Agent_importacion_saneada_v1.7.3.zip" -Push
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$Zip,
    [switch]$Push
)
$ErrorActionPreference = 'Stop'
$branch = (& git branch --show-current).Trim()
if ($LASTEXITCODE -ne 0) { throw "Ejecuta el script dentro del repositorio clonado." }
if ($branch -ne 'chore/bootstrap-tfg-v1.8') {
    throw "Rama incorrecta '$branch'. Ejecuta git switch chore/bootstrap-tfg-v1.8."
}
$root = (& git rev-parse --show-toplevel).Trim()
if ($LASTEXITCODE -ne 0) { throw "No se ha encontrado la raiz Git." }
if ((& git status --porcelain).Count -gt 0) {
    throw "El repositorio tiene cambios locales. Haz commit o guarda los cambios antes de importar."
}
$zipFile = (Resolve-Path -LiteralPath $Zip).Path
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("audit-agent-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Expand-Archive -LiteralPath $zipFile -DestinationPath $tmp -Force
    $goMod = Join-Path $tmp 'src/go.mod'
    if (-not (Test-Path -LiteralPath $goMod -PathType Leaf)) {
        throw "El ZIP no contiene src/go.mod. No se ha importado nada."
    }
    $files = @(Get-ChildItem -LiteralPath $tmp -File -Recurse)
    if ($files.Count -lt 50) { throw "ZIP inesperado: solo $($files.Count) archivos." }
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($tmp.Length).TrimStart([char]92, [char]47).Replace([char]92,'/')
        $valid = $relative -match '^(src|config|docs|scripts)/' -or
          $relative -match '^[^/]+[.]ps1$' -or
          $relative -in @('CHANGELOG.md','README-DEPLOY.md')
        if (-not $valid) { throw "Ruta no esperada en ZIP: $relative" }
        if ($relative -match '(^|/)([.]env|.*[.](pem|key|p12|pfx|db|sqlite3?|log))$') {
            throw "Archivo potencialmente sensible: $relative"
        }
        $textContent = [IO.File]::ReadAllText($file.FullName)
        if ($textContent -match '-----BEGIN [^-]*PRIVATE KEY-----') {
            throw "Clave privada detectada. Detenida importacion: $relative"
        }
    }
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($tmp.Length).TrimStart([char]92, [char]47)
        $target = Join-Path $root $relative
        $parent = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Copy-Item -LiteralPath $file.FullName -Destination $target -Force
    }
    Push-Location $root
    try {
        & git add -- src scripts config docs '*.ps1' CHANGELOG.md README-DEPLOY.md
        if ($LASTEXITCODE -ne 0) { throw "No se pudo preparar el commit" }
        & git diff --cached --check
        if ($LASTEXITCODE -ne 0) { throw "git diff --cached --check detecto errores" }
        Write-Host "Archivos preparados:"
        & git diff --cached --stat
        Write-Host "IMPORTANTE: revisa tambien el diff antes de subir. Esta comprobacion no reemplaza un escaner de secretos."
        if ($Push) {
            & git commit -m 'chore: import sanitized Audit Agent v1.7.3 source'
            if ($LASTEXITCODE -ne 0) { throw "No se ha podido crear el commit" }
            & git push origin chore/bootstrap-tfg-v1.8
            if ($LASTEXITCODE -ne 0) { throw "No se ha podido subir la rama" }
            Write-Host "Importacion subida a la rama de desarrollo."
        } else {
            Write-Host "No se ha hecho push ni commit. Revisa con: git diff --cached"
            Write-Host "Si todo esta correcto: git commit -m 'chore: import sanitized v1.7.3 source'; git push origin chore/bootstrap-tfg-v1.8"
        }
    } finally { Pop-Location }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
