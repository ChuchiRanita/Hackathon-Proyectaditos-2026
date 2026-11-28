# Componentes retirados del flujo activo

Se conservan aquí como referencia, sin montarse ni compilarse desde las
aplicaciones activas:

- `retired-integrations/integration-kits/`: agente Node.js, adaptadores,
  ejemplos y plantillas Docker/Compose.
- `retired-integrations/backend-node-agent-copy/`: copia del agente que estaba
  bajo `apps/backend/node-agent/`; se comprobó que duplicaba el kit.
- `retired-integrations/backend-telemetry/` y
  `retired-integrations/backend-telemetry-route.ts`: ingestión y administración
  de telemetría del agente.
- `retired-integrations/frontend-SiteIntegrationPanel.tsx` y
  `retired-integrations/frontend-telemetry-service.ts`: administración del
  agente y dashboard anterior basado en su telemetría.
- `retired-integrations/gemini-analizador-route.ts`,
  `retired-integrations/frontend-AnalizadorProteccion.tsx` y
  `retired-integrations/frontend-analizadorService.ts`: módulo anterior de
  análisis y llamadas opcionales a Gemini.

La auditoría confirmó que las rutas de telemetría y análisis estaban montadas,
pero no había importaciones de esos módulos en otras partes después de retirar
sus entradas. No se encontró una dependencia npm exclusiva que debiera
eliminarse. El kit y la copia del backend no se integraban como workspaces.

La migración 7 agrega monitoreo, eventos e incidentes. Las migraciones 1–6, las
tablas `site_integrations` y `telemetry_events`, y sus registros existentes se
mantienen; no se borraron datos históricos.

El contenido archivado no es una ruta de instalación ni debe desplegarse como
funcionalidad activa.
