# Validación real en AWS EC2 (entorno de staging)

## Objetivo
Validar agente, MQTT, Hub, SQLite y dashboard con eventos de prueba reproducibles, sin afectar a la instancia que aloja la web en producción.

## Diseño inicial
- EC2 dedicada a staging, Ubuntu 24.04 LTS o SO igual a producción, arquitectura igual a la instancia final.
- Security Group: 443/80 solo si se simula Nginx; acceso administrativo preferentemente por SSM. Si se utiliza SSH, permitir solo IP administrativa.
- Hub ligado a 127.0.0.1:8080; broker en localhost (1883). No exponer 8080/1883 a Internet.
- Usuarios de sistema separados para agente y Hub; SQLite y ficheros de entorno con permisos mínimos.
- IMDSv2 obligatorio y rol IAM con permisos mínimos; sin claves AWS estáticas.

## Etapas
1. Crear instancia de staging aislada y snapshot/AMI de referencia.
2. Instalar broker local y herramientas Linux, registrar versiones.
3. Compilar desde un commit concreto y verificar hashes de los artefactos.
4. Desplegar Hub con base SQLite de staging y credenciales efímeras.
5. Desplegar agente; observar el timer de escaneo y el servicio publisher.
6. Ejecutar pruebas Go, MQTT, API y Playwright de forma controlada.
7. Ejecutar escenarios de caída de broker, Hub y reinicios systemd. Conservar métricas y comprobar que la app web simulada responde.
8. Medir consumo CPU/RAM, E/S disco, pérdida de eventos y latencia de la web.
9. Probar rollback y restauración de copias antes de permitir cualquier despliegue real.

## Evidencias
Guardar en un informe: SHA, AMI/OS, región (sin ID de cuenta), tamaño de instancia, fecha, puertos expuestos, configuración no secreta, pasos, resultados PASS/FAIL/BLOCKED, trazas y cambios observados.

## Prohibido
No ejecutar test-hub-linux.sh ni pruebas que creen usuarios/cambien SSH en producción. No usar credenciales de una instancia de producción para tests Playwright. No incorporar secretos, tokens de inscripción o bases SQLite a los artefactos de GitHub Actions.

## Aprobación
Se exige aprobación manual y criterios de docs/PRUEBAS.md. La existencia de un workflow verde solo confirma su alcance; no demuestra protección contra todas las amenazas.
