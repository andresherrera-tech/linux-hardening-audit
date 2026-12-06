#!/usr/bin/env bash
# ============================================================
# setup-lab.sh - Laboratorio descartable del Proyecto 04
#
# Crea usuarios y un servicio de juguete con fallas deliberadas:
#   - toy-ana  : usuario comun, sin sudo, home 755
#   - toy-svc  : cuenta de servicio sin login
#   - :8080    : HTTP de juguete escuchando en 0.0.0.0
#   - /etc/toy-lab/open.conf con modo 666
#   - /srv/toy-app/secret.txt con modo 666
#
# Tambien instala openssh-server (solo loopback), ufw y python3
# para que la auditoria pueda evaluar los controles de SSH.
#
# Uso: sudo ./lab/setup-lab.sh
# ============================================================
set -uo pipefail

LAB_USER="toy-ana"
SVC_USER="toy-svc"
APP_DIR="/srv/toy-app"
ETC_DIR="/etc/toy-lab"
PIDFILE="/run/toy-lab-http.pid"
LOGFILE="/var/log/toy-lab-http.log"
SSH_LISTEN="/etc/ssh/sshd_config.d/00-lab-listen.conf"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "ERROR: ejecutar con sudo: sudo ./lab/setup-lab.sh" >&2
  exit 1
fi

ok()   { printf '[OK]   %s\n' "$*"; }
info() { printf '[INFO] %s\n' "$*"; }
die()  { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

# ---------------- paquetes ----------------
info "Actualizando listas de apt (solo si hace falta)"
apt-get update -qq || die "apt-get update fallo"

for pkg in openssh-server ufw python3; do
  if dpkg -s "$pkg" >/dev/null 2>&1; then
    ok "paquete presente: $pkg"
  else
    info "instalando $pkg"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkg" \
      || die "no se pudo instalar $pkg"
    ok "paquete instalado: $pkg"
  fi
done

# ---------------- SSH solo loopback ----------------
# Se evalua la politica de autenticacion, pero el servicio no se expone
# fuera de la maquina: escucha en 127.0.0.1 y en un puerto alto.
# Ubuntu 24.04 usa ssh.socket (socket activation), que ignora ListenAddress
# de sshd_config; por eso se overridea el socket tambien.
install -d -m 755 /etc/ssh/sshd_config.d
cat > "$SSH_LISTEN" <<'EOF'
# Proyecto 04 - laboratorio: SSH solo en loopback, nunca expuesto.
ListenAddress 127.0.0.1
Port 2222
EOF
chmod 644 "$SSH_LISTEN"

install -d -m 755 /run/sshd
install -d -m 755 /etc/systemd/system/ssh.socket.d
cat > /etc/systemd/system/ssh.socket.d/99-lab-listen.conf <<'EOF'
[Socket]
ListenStream=
ListenStream=127.0.0.1:2222
EOF
chmod 644 /etc/systemd/system/ssh.socket.d/99-lab-listen.conf

sshd -t 2>/dev/null || die "configuracion sshd invalida"
systemctl daemon-reload
systemctl restart ssh.socket 2>/dev/null || systemctl restart ssh 2>/dev/null || \
  die "no se pudo reiniciar el socket de SSH"
ok "sshd con ListenAddress 127.0.0.1:2222 (socket override)"

# ---------------- usuarios de juguete ----------------
if id "$LAB_USER" >/dev/null 2>&1; then
  ok "usuario presente: $LAB_USER"
else
  useradd -m -s /bin/bash -c "Cuenta de juguete (sin sudo)" "$LAB_USER" \
    || die "no se pudo crear $LAB_USER"
  ok "usuario creado: $LAB_USER"
fi

if id "$SVC_USER" >/dev/null 2>&1; then
  ok "usuario presente: $SVC_USER"
else
  useradd -r -M -s /usr/sbin/nologin -c "Servicio de juguete" "$SVC_USER" \
    || die "no se pudo crear $SVC_USER"
  ok "usuario creado: $SVC_USER"
fi

passwd -l "$LAB_USER" >/dev/null 2>&1 || true
if id -nG "$LAB_USER" | tr ' ' '\n' | grep -qx sudo; then
  gpasswd -d "$LAB_USER" sudo >/dev/null 2>&1 || true
  ok "$LAB_USER retirado del grupo sudo"
fi
chown -R "$LAB_USER:$LAB_USER" "/home/$LAB_USER"
chmod 755 "/home/$LAB_USER"
ok "home de $LAB_USER en modo 755 (falla deliberada)"

# ---------------- archivos de juguete ----------------
install -d -o "$LAB_USER" -g "$LAB_USER" -m 755 "$APP_DIR"
cat > "$APP_DIR/index.html" <<'EOF'
<!doctype html><meta charset="utf-8"><title>Toy App</title>
<h1>Toy App</h1><p>Servicio de juguete del Proyecto 04.</p>
EOF
printf 'token-de-juguete-no-real\n' > "$APP_DIR/secret.txt"
chown -R "$LAB_USER:$LAB_USER" "$APP_DIR"
chmod 644 "$APP_DIR/index.html"
chmod 666 "$APP_DIR/secret.txt"
ok "archivo 666 deliberado: $APP_DIR/secret.txt"

install -d -m 755 "$ETC_DIR"
printf 'clave=de-juguete\n' > "$ETC_DIR/open.conf"
chmod 666 "$ETC_DIR/open.conf"
ok "archivo 666 deliberado: $ETC_DIR/open.conf"

# ---------------- servicio de juguete ----------------
if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  ok "servicio de juguete ya activo (pid $(cat "$PIDFILE"))"
else
  svc_uid=$(id -u "$SVC_USER")
  svc_gid=$(id -g "$SVC_USER")
  nohup setpriv --reuid="$svc_uid" --regid="$svc_gid" --clear-groups \
    python3 -m http.server 8080 --bind 0.0.0.0 --directory "$APP_DIR" \
    >"$LOGFILE" 2>&1 &
  echo $! > "$PIDFILE"
  sleep 1
  if kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    ok "servicio de juguete activo en 0.0.0.0:8080 (pid $(cat "$PIDFILE"))"
  else
    die "el servicio de juguete no arranco; revisar $LOGFILE"
  fi
fi

# ---------------- resumen ----------------
echo
info "Estado del laboratorio"
printf '  %-10s %s\n' "usuario" "$LAB_USER (uid $(id -u "$LAB_USER"))"
printf '  %-10s %s\n' "servicio" "$SVC_USER (uid $(id -u "$SVC_USER"))"
printf '  %-10s %s\n' "http" "$(ss -tlnH 'sport = :8080' 2>/dev/null | awk '{print $4}' | head -1)"
printf '  %-10s %s\n' "ssh" "$(ss -tlnH 'sport = :2222' 2>/dev/null | awk '{print $4}' | head -1)"
echo
info "Siguiente paso: sudo ./audit.sh (foto antes)"
