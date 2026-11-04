# Estrategia de pruebas y evidencias (TFG)

## Pirámide de pruebas

1. **Go**: unitarias, carrera, análisis estático y compilación de agente y Hub.
2. **Integración**: MQTT v5 + Hub + SQLite + API; probar conectividad, suplantación, persistencia, redelivery y reinicios.
3. **Playwright**: interfaz real /login, autenticación, APIs protegidas, vistas del dashboard, roles y logout.
4. **EC2 staging**: instalación desde cero, servicios systemd, detección de eventos sintéticos, recuperación y convivencia con Nginx y la app web.
5. **Producción**: smoke tests no destructivos tras aprobación explícita.

## Evidencia obligatoria por prueba

- Identificador y objetivo.
- Commit Git SHA, fecha, entorno, versión del SO y arquitectura.
- Configuración de prueba sin secretos.
- Pasos reproducibles, resultado esperado, resultado observado.
- Registro, capturas y traza cuando falle.
- Estado PASS/FAIL/BLOCKED (nunca marcar como PASS si no se ejecutó).

## Casos prioritarios

- SEC-01: rechazar evento cuyo agent_id no coincide con la identidad/tópico MQTT (pendiente de corrección).
- SEC-02: negar publicación a un tópico de otro agente mediante ACL por identidad de broker.
- INTEG-01: agente -> broker -> Hub -> SQLite -> API.
- INTEG-02: caída de broker seguida de reconexión y recuperación sin pérdida.
- INTEG-03: duplicación QoS1, idempotencia en almacenamiento.
- UI-01: acceso anónimo a API -> 401.
- UI-02: login inválido -> error.
- UI-03: login válido -> dashboard y sesión.
- EC2-01: Hub y broker sin puertos públicos.
- EC2-02: despliegue/upgrade/rollback sin interrumpir la aplicación web.

## Restricciones

Playwright verifica navegador y API, pero **no** sustituye los tests de seguridad del agente Linux. No ejecutar scripts que alteren usuarios, firewall, claves SSH o puertos en producción.

Los workflows iniciales no están validados hasta importar el código y ejecutar GitHub Actions.
