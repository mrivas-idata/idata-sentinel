# Configura en Windows la conexión a Supabase y (opcional) el correo de avisos.
# Las contraseñas se escriben aquí, en tu equipo: no se muestran ni se envían a nadie.
$ErrorActionPreference = "Stop"
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

function Read-Secret([string]$prompt) {
    $s = Read-Host -AsSecureString $prompt
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

Write-Host ""
Write-Host "=== 1. Conexión a Supabase ===" -ForegroundColor Cyan
Write-Host "En Supabase: Connect -> Session pooler -> copia la cadena (la que dice [YOUR-PASSWORD])."
$uri = (Read-Host "Pega aquí la cadena y presiona Enter").Trim()
if ($uri -notmatch '^postgres(ql)?://') { Write-Host "Eso no parece una cadena de Supabase (debe empezar con postgresql://)." -ForegroundColor Red; exit 1 }
$pass = Read-Secret "Escribe la contraseña de la base de datos (no se verá al escribir)"
$enc = [Uri]::EscapeDataString($pass)
if ($uri.Contains("[YOUR-PASSWORD]")) { $url = $uri.Replace("[YOUR-PASSWORD]", $enc) }
else { $url = $uri -replace '^(postgres(ql)?://[^:/@]+)(:[^@]*)?@', ('$1:' + $enc.Replace('$', '$$') + '@') }
if ($url -notmatch '\?') { $url += "?sslmode=require" }

Write-Host "Probando la conexión..."
$env:IDATA_SENTINEL_DATABASE_URL = $url
$out = & $py (Join-Path $PSScriptRoot "scripts\probar_conexion.py") 2>$null
if (-not ($out -match 'TABLAS 3')) {
    if ($out -match 'TABLAS') { Write-Host "Conecta, pero faltan las tablas: ejecuta docs\supabase\esquema_supabase.sql en el SQL Editor de Supabase." -ForegroundColor Yellow }
    else { Write-Host "No se pudo conectar. Revisa la cadena y la contraseña, y vuelve a intentarlo." -ForegroundColor Red }
    exit 1
}
[Environment]::SetEnvironmentVariable("IDATA_SENTINEL_DATABASE_URL", $url, "User")
Write-Host "Conexión correcta y guardada." -ForegroundColor Green

Write-Host ""
Write-Host "=== 2. Correo de avisos (opcional) ===" -ForegroundColor Cyan
$ans = Read-Host "¿Configurar el correo que avisa al admin de cuentas nuevas? (s/n)"
if ($ans -match '^[sS]') {
    $smtpHost = Read-Host "Servidor de correo [smtp.gmail.com]"
    if (-not $smtpHost) { $smtpHost = "smtp.gmail.com" }
    $smtpUser = Read-Host "Correo que envía los avisos (ej. avisos@idatachile.com)"
    $smtpPass = Read-Secret "Contraseña de aplicación de ese correo (no se verá al escribir)"
    [Environment]::SetEnvironmentVariable("IDATA_SMTP_HOST", $smtpHost.Trim(), "User")
    [Environment]::SetEnvironmentVariable("IDATA_SMTP_PORT", "587", "User")
    [Environment]::SetEnvironmentVariable("IDATA_SMTP_USER", $smtpUser.Trim(), "User")
    [Environment]::SetEnvironmentVariable("IDATA_SMTP_FROM", $smtpUser.Trim(), "User")
    [Environment]::SetEnvironmentVariable("IDATA_SMTP_PASSWORD", $smtpPass, "User")
    Write-Host "Correo guardado." -ForegroundColor Green
}

Write-Host ""
Write-Host "Listo. Vuelve al chat y escribe: listo" -ForegroundColor Green
