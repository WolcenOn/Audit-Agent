# Audit Agent — proyecto TFG (privado)

Herramienta experimental de monitorización de seguridad para servidores Linux, con agente en Go, publicación de eventos MQTT v5 y panel central Audit Hub (Go + SQLite).

> **Estado:** código fuente v1.7.3 integrado desde `main` en la rama de desarrollo, con documentación y CI/E2E en construcción. La validación completa en AWS EC2 está pendiente; esta rama no está aprobada para producción.

## Objetivo

Complementar los controles de seguridad de una EC2 que aloja una aplicación web. Detecta cambios relevantes del sistema (usuarios, grupos, puertos, servicios, archivos y señales de autenticación SSH). No actúa como WAF ni monitoriza automáticamente la lógica de la aplicación web.

## Situación del repositorio

La rama `chore/bootstrap-tfg-v1.8` incorpora el código v1.7.3 presente en `main`, la documentación de desarrollo y los workflows de Go y Playwright. Los binarios compilados, resultados históricos del laboratorio y el manifiesto SHA256SUMS antiguo se han excluido de la rama de desarrollo. Se debe seguir revisando los scripts y ejemplos antes de distribuir el proyecto.

- [Cómo importar el código](docs/IMPORTACION.md)
- [Guía de desarrollo](docs/DESARROLLO.md)
- [Plan y evidencias de pruebas](docs/PRUEBAS.md)
- [Seguridad y reporte de vulnerabilidades](SECURITY.md)
- [Licencias y atribuciones](docs/LICENCIAS.md)

## Desarrollo local

    cd src
    go mod download
    go test ./...
    go test -race ./...
    go vet ./...
    go build ./cmd/audit-agent
    go build ./cmd/audit-hub

## Dashboard — pruebas Playwright

    cd tests/playwright
    npm install
    npx playwright install chromium
    npm test

Las pruebas necesitan un Hub arrancado en localhost (por defecto 127.0.0.1:8080). La pipeline crea un usuario de prueba efímero; nunca usar cuentas ni datos reales de producción.

## Política del repositorio

Privado, revisión mediante Pull Requests, sin credenciales, certificados privados, bases de datos ni resultados de laboratorio identificables. El uso académico y el aprovechamiento de código asistido por IA se documentarán en la memoria del TFG. No hay licencia de código abierto concedida sobre el código propio; se respetarán las licencias de las dependencias de terceros.

## Hitos

1. Importación segura y línea base CI.
2. Autenticación e identidad MQTT.
3. Persistencia y recuperación de eventos.
4. Endurecimiento y despliegue EC2 staging.
5. Monitorización de seguridad web (v1.9).
