#!/bin/sh
# Arranque del contenedor. Railway monta el volumen como root y la app corre como
# `sentinel`: si el contenedor parte como root (RAILWAY_RUN_UID=0), se entrega el
# volumen a ese usuario y se dejan los privilegios antes de ejecutar la app.
set -e

# Rutas relativas (audit_log.json, evidencia de autorizaciones) quedan en el volumen.
cd /data

if [ "$(id -u)" = "0" ]; then
    chown -R sentinel:sentinel /data
    export HOME=/home/sentinel
    exec setpriv --reuid=sentinel --regid=sentinel --init-groups --no-new-privs "$@"
fi
exec "$@"
