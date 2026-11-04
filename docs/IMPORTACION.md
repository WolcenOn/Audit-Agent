# Importación inicial del código (TFG)

Estado: **pendiente de integrar el paquete de código limpio en esta rama**.

1. Clonar el repositorio privado y cambiar a la rama chore/bootstrap-tfg-v1.8.
2. Copiar desde el paquete de importación solo src/, scripts/, docs/ heredados, config/ de ejemplos, scripts PowerShell, README-DEPLOY.md y CHANGELOG.md.
3. No copiar dist/, test-results/, SHA256SUMS heredado, claves PEM, .env, bases de datos, tokens, logs o archivos de configuración reales.
4. Revisar el diff con git status, git diff --check, y buscar secretos mediante gitleaks o herramienta equivalente.
5. Ejecutar cd src && go mod download && go test ./... && go build ./cmd/... en un entorno con acceso a dependencias.
6. Subir los cambios a **esta rama**, no a main.
7. Registrar los resultados de GitHub Actions antes de solicitar aprobación del Pull Request.

Los scripts antiguos de pruebas de Linux pueden crear usuarios temporales y abrir/cerrar puertos: **ejecutar solo en una EC2 de staging**.

Los resultados antiguos de laboratorio no son evidencia de que la versión actual esté aprobada; crear nuevos informes con fecha, SHA y entorno.
