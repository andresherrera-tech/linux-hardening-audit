#!/usr/bin/env bash
# ============================================================
# teardown-lab.sh - Retira los artefactos del laboratorio
#
# Por defecto elimina usuarios, archivos y servicio de juguete.
# Deja instalado el hardening del servidor (SSH loopback, ufw,
# auditd) porque es el resultado del proyecto.
#
# Con --revert tambien desactiva ufw y auditd y retira el drop-in
# de autenticacion SSH. Mantiene el SSH en loopback para no
# exponer el puerto 22.
#
# Uso: sudo ./lab/teardown-lab.sh [--revert]
# ============================================================
set -uo pipefail

LAB_USER="toy-ana"
SVC_USER="toy-svc"
APP_DIR="/srv/toy-app"
ETC_DIR="/etc/toy-lab"
PIDFILE="/run/toy-lab-http.pid"
LOGFILE="/var/log/toy-lab-http.log"
SSH_HARDEN="/etc/ssh/sshd_config.d/99-hardening-lab.conf"

REVERT=0
case "${1:-}" in
  "")        ;;
  --revert)  REVERT=1 ;;
  -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
  *)         echo "ERROR: opcion desconocida: $1" >&2; exit 1 ;;
esac

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "ERROR: ejecutar con sudo: sudo ./lab/teardown-lab.sh" >&2
  exit 1
fi

ok()   { printf '[OK]    %s\n' "$*"; }
info() { printf '[INFO]  %s\n' "$*"; }

# servicio
if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  kill "$(cat "$PIDFILE")" 2>/dev/null || true
  sleep 1
  kill -9 "$(cat "$PIDFILE")" 2>/dev/null || true
  ok "servicio detenido"
else
  pkill -f 'python3 -m http.server 8080' 2>/dev/null || true
fi
rm -f "$PIDFILE" "$LOGFILE"

# usuarios
if id "$LAB_USER" >/dev/null 2>&1; then
  pkill -KILL -u "$LAB_USER" 2>/dev/null || true
  userdel -r "$LAB_USER" >/dev/null 2>&1 && ok "usuario eliminado: $LAB_USER" \
    || info "no se pudo eliminar $LAB_USER (revisar procesos)"
fi
if id "$SVC_USER" >/dev/null 2>&1; then
  pkill -KILL -u "$SVC_USER" 2>/dev/null || true
  userdel "$SVC_USER" >/dev/null 2>&1 && ok "usuario eliminado: $SVC_USER" \
    || info "no se pudo eliminar $SVC_USER"
fi

# archivos
rm -rf "$APP_DIR" "$ETC_DIR"
ok "archivos de juguete eliminados"

if [[ "$REVERT" -eq 1 ]]; then
  if command -v ufw >/dev/null 2>&1; then
    ufw --force disable >/dev/null 2>&1 && ok "ufw desactivado"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now auditd >/dev/null 2>&1 && ok "auditd detenido"
  fi
  rm -f "$SSH_HARDEN"
  ok "drop-in 99-hardening-lab.conf retirado (SSH sigue en loopback)"
  systemctl daemon-reload
  systemctl restart ssh.socket 2>/dev/null || true
else
  info "hardening del servidor conservado (usar --revert para deshacerlo)"
fi

echo
info "Si el laboratorio era una VM o distro descartable, el paso final es"
info "eliminarla desde el host (por ejemplo: wsl --unregister Ubuntu-24.04)."
