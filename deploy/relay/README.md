# Autoalojamiento de `envdrop-relay` (Docker + NGINX WSS)

Guía de despliegue para ejecutar el servidor relay ciego y efímero de EnvDrop detrás de un proxy inverso NGINX con TLS (`WSS`).

## Requisitos

- **Docker** y **Docker Compose** (v2).
- Certificados TLS válidos colocados en `deploy/relay/certs/`:
  - `deploy/relay/certs/fullchain.pem`
  - `deploy/relay/certs/privkey.pem`

## Certificados TLS

### Pruebas locales (autofirmado con `openssl`)

```bash
mkdir -p deploy/relay/certs
openssl req -x509 -newkey rsa:4096 -sha256 -days 30 -nodes \
  -keyout deploy/relay/certs/privkey.pem \
  -out deploy/relay/certs/fullchain.pem \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

### Producción (Let's Encrypt / ACME)

Para despliegues accesibles desde Internet, utiliza certificados emitidos por una CA confiable (por ejemplo mediante `certbot` / ACME) y monta o copia `fullchain.pem` y `privkey.pem` en `deploy/relay/certs/` con permisos restrictivos. Recuerda recargar NGINX tras renovar los certificados (`docker compose exec nginx nginx -s reload`).

## Variables de entorno de `envdrop-relay`

| Variable | Valor por defecto en Compose | Descripción |
|---|---|---|
| `ENVDROP_RELAY_BIND` | `0.0.0.0:8080` | Dirección y puerto TCP internos donde escucha el relay HTTP/WebSocket. |
| `ENVDROP_SESSION_TTL_SECS` | `300` | Tiempo de vida máximo (en segundos) de una sala temporal en memoria (alineado con `SESSION_TTL_SECS = 300` de `PROTOCOL.md`). |
| `ENVDROP_MAX_CONN_SECS` | `330` | Duración máxima de una conexión WebSocket antes de cerrarla automáticamente. |
| `ENVDROP_MAX_ROOMS` | `1024` | Número máximo simultáneo de salas efímeras activas en memoria. |
| `ENVDROP_IP_RATE_LIMIT` | `60` | Límite de tasa de conexiones/solicitudes por dirección IP. |
| `ENVDROP_SESSION_MSG_RATE` | `20` | Límite de mensajes por segundo permitidos dentro de una misma sesión. |
| `ENVDROP_TRUST_PROXY` | `true` | Indica si el relay debe respetar las cabeceras `X-Real-IP` / `X-Forwarded-For` enviadas por NGINX. |
| `ENVDROP_LOG` | `info` | Nivel de filtro de trazas operativas (`error`, `warn`, `info`, `debug`). |

## Puesta en marcha y verificación

Desde el directorio `deploy/relay`:

```bash
cd deploy/relay
docker compose up -d --build
```

Comprobar el estado de salud del relay a través de NGINX (añade `-k` si usas certificado autofirmado):

```bash
curl -fsS https://localhost/health
```

Para detener y eliminar los contenedores efímeros:

```bash
docker compose down
```

## Privacidad y no persistencia

- **Sin almacenamiento persistente:** ni `relay` ni `nginx` montan volúmenes de escritura. Ambos contenedores se ejecutan con sistema de archivos raíz en solo lectura (`read_only: true`), capacidades Linux eliminadas (`cap_drop: [ALL]`) y `no-new-privileges:true`.
- **Salas únicamente en memoria:** las sesiones existen exclusivamente en RAM durante su TTL (`300 s` por defecto) y desaparecen por completo al cerrarse o reiniciar el contenedor.
- **Sin logs de acceso en NGINX:** `access_log off` está configurado de forma global y explícita en `/ws` y `/health` para evitar registrar direcciones IP de clientes, rutas o marcas de tiempo.
- **Relay ciego al contenido:** conforme a `PROTOCOL.md`, el relay nunca recibe códigos de invitación, claves derivadas ni secretos en claro; únicamente retransmite sobres JSON cifrados de extremo a extremo.
