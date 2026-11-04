# Dashboard Intelligence (Hub v1.6)

## Objetivo
Convertir Audit Hub de una lista de eventos en una consola operativa centrada en cambios, riesgo reciente y priorización.

## Métricas actuales
- Agentes online y no-online.
- Eventos en 24 horas y 7 días.
- Incidentes, HIGH y CRITICAL en 24 horas.
- Actividad por hora durante las últimas 24 horas.
- Distribución por severidad.
- Top de tipos de evento durante 7 días.
- Métricas por agente.

## Score de riesgo reciente
El score es determinista y explicable, no una valoración de cumplimiento completa. Parte de 100 y aplica estas penalizaciones sobre señales recientes:

- evento HIGH en las últimas 24 h: -7
- evento CRITICAL en las últimas 24 h: -15
- agente cuyo estado no es online: -20

El valor mínimo es 0 y el máximo 100. Esta fórmula está pensada como primera versión y no sustituye una evaluación de postura completa.

## Siguiente evolución
Cuando el agente publique postura estructurada, el score podrá incorporar firewall, configuración SSH, violaciones de política, antigüedad del último scan, versiones del agente y otras señales sin inferir datos que el Hub no posee.
