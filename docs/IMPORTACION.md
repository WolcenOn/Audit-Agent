# Importación inicial del código (TFG)

Estado: **código fuente integrado desde `main` en `chore/bootstrap-tfg-v1.8`**. Esta guía conserva el procedimiento para reproducir la importación y verificar su integridad.

1. Clonar el repositorio privado y cambiar a la rama chore/bootstrap-tfg-v1.8.
2. Copiar desde el paquete de importación solo src/, scripts/, docs/ heredados, config/ de ejemplos, scripts PowerShell, README-DEPLOY.md y CHANGELOG.md.
3. No copiar dist/, test-results/, SHA256SUMS heredado, claves PEM, .env, bases de datos, tokens, logs o archivos de configuración reales.
4. Revisar el diff con git status, git diff --check, y buscar secretos mediante gitleaks o herramienta equivalente.
5. Ejecutar cd src && go mod download && go test ./... && go build ./cmd/... en un entorno con acceso a dependencias.
6. Subir futuras modificaciones a una rama de desarrollo, nunca directamente a main.
7. Registrar los resultados de GitHub Actions antes de solicitar aprobación del Pull Request.

Los scripts antiguos de pruebas de Linux pueden crear usuarios temporales y abrir/cerrar puertos: **ejecutar solo en una EC2 de staging**.

Los resultados antiguos de laboratorio no son evidencia de que la versión actual esté aprobada; crear nuevos informes con fecha, SHA y entorno.

## Importación asistida en Windows PowerShell

Desde la carpeta clonada del repositorio privado:

```powershell
git switch chore/bootstrap-tfg-v1.8
.\\tools\\Import-AuditAgentCleanSource.ps1 -Zip "$HOME\\Downloads\\Audit_Agent_importacion_saneada_v1.7.3.zip"
git diff --cached --stat
git diff --cached --check
# Revisa que no hay claves ni información privada antes de confirmar
git commit -m "chore: import sanitized Audit Agent v1.7.3 source"
git push origin chore/bootstrap-tfg-v1.8
```

El script se detiene si el ZIP no contiene `src/go.mod`, detecta rutas inesperadas o el repositorio tiene cambios locales. **No realiza el commit ni el push por defecto**.
`src/go.mod` ya existe en la rama y las pruebas Go/Playwright se ejecutan en GitHub Actions. No considerarlas aprobadas hasta que las ejecuciones finalicen correctamente y se revisen sus evidencias.

## Revisión de lo ya subido a main

La importación original a `main` incluyó binarios en `dist/`, un manifiesto SHA256SUMS desactualizado y un resultado histórico en `test-results/`. La rama de trabajo los excluye y el PR propone retirarlos de `main`; no basta con `.gitignore` para quitar archivos ya versionados.

Antes de publicar o distribuir el proyecto, revisar todos los scripts, configuraciones y el historial Git para detectar IP reales, tokens, claves y rutas operativas. Eliminar un archivo en un commit no elimina automáticamente su contenido del historial. Si se encuentra un secreto, revocarlo y aplicar limpieza del historial siguiendo un procedimiento acordado.
