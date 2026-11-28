# QRO Sentinel

Base inicial de una plataforma externa para administrar y monitorear la seguridad
de varios sitios institucionales. No es un portal gubernamental.

## Requisitos

- Node.js 20.19+ o 22.12+ (se recomienda una versión LTS compatible).
- npm 10 o superior.

SQLite se ejecuta localmente como una base de datos en archivo; no requiere
instalar ni configurar un servidor de base de datos.

## Ejecutar en Windows

Abre PowerShell en la carpeta del proyecto y ejecuta:

```powershell
npm install
npm run dev
```

La interfaz estará disponible en <http://localhost:5173> y el API en
<http://localhost:3001>. El comando de desarrollo inicia ambos procesos; usa
`Ctrl+C` para detenerlos.

El API abre o crea `data/qro-sentinel.sqlite` al iniciar y crea la tabla `sites`
si aún no existe. Las migraciones versionadas actualizan la base existente sin
reemplazar los registros. Los sitios activos o marcados como verificados por
versiones anteriores, pero sin evidencia DNS registrada, vuelven a pendiente de
verificación. Los datos permanecen en ese archivo al reiniciar.

## Comprobar el API

Abre <http://localhost:3001/api/health> en el navegador o ejecuta:

```powershell
Invoke-RestMethod http://localhost:3001/api/health
```

La respuesta esperada es:

```json
{
  "status": "ok",
  "database": "connected"
}
```

La interfaz también consulta esta ruta y muestra el estado real de conexión al
API y a SQLite.

## Sitios protegidos

La interfaz permite registrar, buscar, filtrar, editar, pausar/reactivar y
eliminar sitios. Todos los registros nuevos quedan pendientes de verificación.
La propiedad se puede comprobar mediante un registro DNS TXT antes de habilitar
futuros análisis. Esta versión no ejecuta análisis de seguridad ni realiza
solicitudes HTTP a los sitios registrados.

### Roles y acceso

Las cuentas con correo verificado que coincidan con `VITE_ADMIN_EMAILS` o
`VITE_ADMIN_DOMAINS` en `apps/frontend/.env` reciben el rol **Administrador**.
Las demás cuentas verificadas reciben el rol **Ciudadano** y solo ven el
analizador de enlaces. Las listas aceptan varios valores separados por comas.

El frontend oculta la administración a ciudadanos y el API valida también el
token de Firebase y los permisos para todas las rutas `/api/sites`. Configura
los mismos correos y dominios en `apps/backend/.env` (`ADMIN_EMAILS`,
`ADMIN_DOMAINS`) y define `FIREBASE_PROJECT_ID`. Usa
`apps/backend/.env.example` como referencia. Las variables `VITE_*` se publican
en el navegador; la autorización real del API utiliza la configuración privada
del backend.

Rutas disponibles:

- `GET /api/sites?search=texto&status=pending_verification`
- `GET /api/sites/stats`
- `GET /api/sites/:id`
- `POST /api/sites`
- `PUT /api/sites/:id`
- `PATCH /api/sites/:id/status` con `{ "status": "paused" }` o `{ "status": "active" }`
- `DELETE /api/sites/:id`
- `GET /api/sites/:id/verification`
- `POST /api/sites/:id/verification/challenge`
- `POST /api/sites/:id/verification/verify`
- `GET /api/sites/:id/demo`
- `POST /api/sites/:id/demo/enable`
- `POST /api/sites/:id/demo/disable`

### Verificación DNS manual

1. En la lista de sitios, abre el menú de acciones del sitio y selecciona
   **Detalles y verificación**.
2. Pulsa **Verificar dominio**. La interfaz muestra el nombre y valor del
   registro TXT; el token original solo se entrega al crear el desafío.
3. En el proveedor DNS del dominio, crea un registro TXT con el nombre completo
   mostrado (`_qro-sentinel-verification.DOMINIO`) y el valor
   `qro-sentinel-verification=TOKEN_GENERADO`.
4. Espera la propagación DNS y pulsa **Verificar ahora**. El desafío vence a
   los 60 minutos. Si venció o agotó los intentos, genera uno nuevo.

La API consulta únicamente ese nombre DNS TXT. Limita la generación a cinco
desafíos por hora y las comprobaciones a quince solicitudes cada diez minutos
por cliente; cada desafío permite cinco intentos.

### Modo de demostración local

Está deshabilitado de forma predeterminada. Para probar sitios locales, configura
estas variables en PowerShell **antes de iniciar** `npm run dev`:

```powershell
$env:SENTINEL_DEMO_MODE = "true"
$env:SENTINEL_DEMO_TARGETS = "http://localhost:5173,http://127.0.0.1:5173"
npm run dev
```

Solo se habilitan como `demo_only` las URL que coinciden exactamente con los
destinos locales configurados. El modo demo no verifica dominios mediante DNS y
no debe habilitarse en producción. Para desactivarlo, establece
`SENTINEL_DEMO_MODE` en `false` y reinicia el backend.

Variables:

- `SENTINEL_DEMO_MODE`: `true` para habilitar el modo de laboratorio; por
  defecto `false`.
- `SENTINEL_DEMO_TARGETS`: lista separada por comas de orígenes HTTP locales
  exactos autorizados; por defecto está vacía.
- `SQLITE_DATABASE_PATH`: ruta opcional al archivo SQLite; por defecto
  `data/qro-sentinel.sqlite`.

Para ejecutar las pruebas automatizadas de CRUD, validación, migraciones y
verificación:

```powershell
npm test
```

## Estructura

```text
apps/
  backend/
    src/
      config/       # SQLite y migraciones versionadas
      errors/       # Errores HTTP de la aplicación
      sites/        # Validación, lógica, tipos y persistencia de sitios
      middleware/   # Manejo de errores
      routes/       # Endpoints HTTP
      app.ts        # Configuración de Express
      server.ts     # Inicio y cierre del servidor
  frontend/
    src/
      components/   # Componentes de interfaz
      services/     # Comunicación con el API
      styles/       # Estilos globales y de la aplicación
      App.tsx
      main.tsx
```

## Comandos

- `npm run dev`: inicia frontend y backend en modo desarrollo.
- `npm run build`: compila ambos workspaces.
