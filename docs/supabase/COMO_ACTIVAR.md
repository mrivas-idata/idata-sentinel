# Usar Supabase (PostgreSQL) en IDATA Sentinel

Sin configuración, IDATA Sentinel guarda todo en archivos SQLite. Para que use
Supabase basta con una variable de entorno. El código no cambia.

## 1. Crear las tablas (una sola vez)

En Supabase → **SQL Editor**, pega y ejecuta `esquema_supabase.sql`.
Se puede ejecutar más de una vez sin problema.

## 2. Definir la conexión (solo en tu equipo o servidor)

Copia la cadena **Session pooler** desde Supabase → Connect. Reemplaza
`[YOUR-PASSWORD]` por la contraseña de la base y defínela en la terminal donde
inicias el servidor:

```powershell
$env:IDATA_SENTINEL_DATABASE_URL = "postgresql://postgres.<ref>:<contraseña>@aws-...pooler.supabase.com:5432/postgres"
```

- No la pegues en chats, correos ni en el repositorio.
- La clave de cifrado (`IDATA_SENTINEL_ENCRYPTION_KEY`) sigue siendo la misma y
  solo vive en el servidor, nunca en la base.

Al iniciar, el programa revisa que las tablas existan. Si faltan, se detiene con
un aviso. No crea ni borra tablas por su cuenta.

## 3. Volver a SQLite

Quita la variable (`Remove-Item Env:IDATA_SENTINEL_DATABASE_URL`) y reinicia.
Los archivos SQLite no se tocan mientras se usa Supabase.

## Notas

- Las cuentas, sesiones, créditos, dominios y análisis van a Supabase. Cada
  análisis queda ligado a su cuenta (`user_id`) y una cuenta nunca ve los de otra.
- Pasar los datos actuales de SQLite a Supabase es un paso aparte. Requiere
  autorización, un respaldo previo y verificar después saldos e historial.
- Pruebas del modo PostgreSQL (con un Postgres temporal local, nunca la base real):
  `$env:IDATA_SENTINEL_TEST_PG="1"; .venv\Scripts\python.exe -m pytest -q`
