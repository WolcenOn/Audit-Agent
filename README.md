# Audit Agent — proyecto TFG (privado)

Herramienta experimental de monitorización de seguridad para servidores Linux, con agente en Go, publicación de eventos MQTT v5 y panel central Audit Hub (Go + SQLite).

> **Estado:** preparando importación de la base v1.7.3. No se ha completado la validación en AWS EC2 ni se recomienda instalar esta rama en producción.

## Objetivo

Complementar los controles de seguridad de una EC2 que aloja una aplicación web. Detecta cambios relevantes del sistema (usuarios, grupos, puertos, servicios, archivos y señales de autenticación SSH). No actúa como WAF ni monitoriza automáticamente la lógica de la aplicación web.

## Situación del repositorio

La rama chore/bootstrap-tfg-v1.8 contiene documentación de desarrollo y el esqueleto de CI/E2E. **El código fuente original debe importarse desde una copia saneada del paquete v1.7.3** antes de poder ejecutar las pruebas de GitHub Actions.

- [Cómo importar el código](docs/IMPORTACION.md)
- [Guía de desarrollo](docs/DESARROLLO.md)
- [Plan y evidencias de pruebas](docs/PRUEBAS.md)
- [Seguridad y reporte de vulnerabilidades](SECURITY.md)
- [Licencias y atribuciones](docs/LICENCIAS.md)

## Desarrollo local (tras importar el código)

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
