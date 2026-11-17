# Guía de desarrollo (Audit Agent / TFG)

## Alcance

Audit Agent monitoriza seguridad del SO Linux y comunica eventos al Hub por MQTT. Complementa Security Groups, hardening, actualizaciones, protección de la aplicación web y controles nativos de AWS. No sustituye WAF, IDS de red ni análisis de vulnerabilidades web.

## Estructura

- src/cmd/audit-agent: ejecutable del agente.
- src/cmd/audit-hub: Hub y panel web integrado.
- src/internal: recolectores, estado, políticas, cola, almacenamiento, comunicación y correlación.
- scripts: instalación y operación Linux.
- tests/playwright: verificaciones del dashboard.
- docs: arquitectura, pruebas y manuales.

## Flujo de cambios

1. Abrir issue con objetivo, riesgos y aceptación.
2. Crear una rama de funcionalidad a partir de main actualizada.
3. Añadir pruebas que reproduzcan el problema.
4. Implementar un cambio acotado.
5. Ejecutar format, go vet, go test, go test -race, go build y tests de scripts.
6. Documentar configuración, migraciones, rollback y resultados.
7. Abrir Pull Request y no fusionarlo con checks fallidos.

## Comandos básicos

    cd src
    go mod download
    gofmt -w ./cmd ./internal
    go vet ./...
    go test ./...
    go test -race ./...
    go build ./cmd/audit-agent
    go build ./cmd/audit-hub

Para Bash:

    bash -n scripts/*.sh

## Política de cambios

No cambiar automáticamente las políticas del firewall, SSH ni bloquear IP sin revisión. Las pruebas destructivas o con privilegios elevados solo deben ejecutarse en staging dedicado.

No incluir datos personales, direcciones operativas, credenciales o eventos reales de producción en capturas, fixtures, informes o repositorio.
