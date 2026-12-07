#!/usr/bin/env bash
# ============================================================
# hardening-lab.sh - Remediacion del laboratorio (Proyecto 04)
#
# Aplica el hardening que hardening.sh deja como paso manual:
#   - SSH local: sin root, sin password, MaxAuthTries 3
#   - firewall ufw: deny incoming, allow outgoing, loopback
#   - auditd: instalado y activo
#   - permisos: home 750, secret 600, open.conf 644, sudoers 440
#   - apaga el servicio de juguete
#
# Guarda un backup de la configuracion de SSH y del estado de ufw.
# Uso: sudo ./lab/hardening-lab.sh
# ============================================================
set -uo pipefail

LAB_USER="toy-ana"
APP_DIR="/srv/toy-app"
ETC_DIR="/etc/toy-lab"
PIDFILE="/run/toy-lab-http.pid"
SSH_HARDEN="/etc/ssh/sshd_config.d/99-hardening-lab.conf"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_ROOT="${HARDENING_BACKUP_DIR:-/var/backups/linux-hardening-audit}"
BACKUP_DIR="$BACKUP_ROOT/lab-$STAMP"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "ERROR: ejecutar con sudo: sudo ./lab/hardening-lab.sh" >&2
  exit 1
fi

ok()   { printf '[OK]    %s\n' "$*"; }
warn() { printf '[WARN]  %s\n' "$*"; }
info() { printf '[INFO]  %s\n' "$*"; }

mkdir -p "$BACKUP_DIR"
# Solo configuracion: no copiar claves privadas de host al backup.
if [[ -f /etc/ssh/sshd_config ]]; then
  cp -a /etc/ssh/sshd_config "$BACKUP_DIR/sshd_config" 2>/dev/null || true
fi
if [[ -d /etc/ssh/sshd_config.d ]]; then
  cp -a /etc/ssh/sshd_config.d "$BACKUP_DIR/sshd_config.d" 2>/dev/null || true
fi
if command -v ufw >/dev/null 2>&1; then
  ufw status verbose > "$BACKUP_DIR/ufw-before.txt" 2>&1 || true
fi
stat -c '%A %a %U:%G %n' "/home/$LAB_USER" "$APP_DIR/secret.txt" \
  "$ETC_DIR/open.conf" /etc/sudoers > "$BACKUP_DIR/permisos-before.txt" 2>/dev/null || true
ok "backup en $BACKUP_DIR"

# ---------------- SSH ----------------
install -d -m 755 /etc/ssh/sshd_config.d
cat > "$SSH_HARDEN" <<'EOF'
# Proyecto 04 - hardening del laboratorio
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
EOF
chmod 644 "$SSH_HARDEN"
install -d -m 755 /run/sshd

if sshd -t 2>"$BACKUP_DIR/sshd-t.err"; then
  ok "sshd -t: configuracion valida"
else
  warn "sshd -t fallo; se retira el drop-in para no romper el servicio"
  cat "$BACKUP_DIR/sshd-t.err" >&2
  rm -f "$SSH_HARDEN"
fi

systemctl daemon-reload
systemctl restart ssh.socket 2>/dev/null || systemctl restart ssh 2>/dev/null || \
  warn "no se pudo reiniciar el socket SSH (revisar systemctl status ssh.socket)"
if sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2}' | grep -qx no; then
  ok "SSH: PermitRootLogin no"
fi
if sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2}' | grep -qx no; then
  ok "SSH: PasswordAuthentication no"
fi
if sshd -T 2>/dev/null | awk '$1=="maxauthtries"{print $2}' | grep -qx 3; then
  ok "SSH: MaxAuthTries 3"
fi

# ---------------- firewall ----------------
if ! command -v ufw >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw || warn "no se pudo instalar ufw"
fi
if command -v ufw >/dev/null 2>&1; then
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw allow in on lo >/dev/null 2>&1 || true
  ufw logging on >/dev/null 2>&1 || true
  # ufw enable sin permitir SSH corta el acceso remoto. El laboratorio escucha
  # en loopback, pero en un servidor real hay que permitir el puerto primero.
  ssh_exposed=$(ss -tlnH 2>/dev/null \
    | awk '$4 ~ /:22$/ || $4 ~ /:2222$/ {print $4}' \
    | grep -vE '^(127\.|\[::1\])' | head -1)
  if [[ -n "$ssh_exposed" ]]; then
    warn "SSH escucha en $ssh_exposed (no loopback): no se activa ufw para no cortar el acceso"
    warn "permitir SSH y activar a mano: sudo ufw allow 22/tcp && sudo ufw enable"
  elif ufw --force enable >/dev/null 2>&1; then
    ok "ufw activo (deny incoming, allow outgoing)"
  else
    warn "ufw no pudo activarse (revisar: ufw status verbose)"
  fi
fi

# ---------------- auditd ----------------
if ! command -v auditctl >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd || warn "no se pudo instalar auditd"
fi
if command -v auditctl >/dev/null 2>&1; then
  systemctl enable auditd >/dev/null 2>&1 || true
  systemctl reset-failed auditd >/dev/null 2>&1 || true
  if systemctl start auditd >/dev/null 2>&1 && systemctl is-active --quiet auditd; then
    ok "auditd activo"
  else
    warn "auditd instalado pero no arranco: el kernel de WSL niega el netlink de auditoria"
    warn "en una VM real el servicio arranca; aca queda como limite del entorno"
  fi
fi

# ---------------- permisos ----------------
chown -R "$LAB_USER:$LAB_USER" "/home/$LAB_USER" 2>/dev/null || true
chmod 750 "/home/$LAB_USER" && ok "home de $LAB_USER: 750"

if [[ -f "$APP_DIR/secret.txt" ]]; then
  chown "$LAB_USER:$LAB_USER" "$APP_DIR/secret.txt" 2>/dev/null || true
  chmod 600 "$APP_DIR/secret.txt" && ok "$APP_DIR/secret.txt: 600"
fi
if [[ -f "$ETC_DIR/open.conf" ]]; then
  chmod 644 "$ETC_DIR/open.conf" && ok "$ETC_DIR/open.conf: 644"
fi
if [[ -f /etc/sudoers ]]; then
  chmod 440 /etc/sudoers && ok "/etc/sudoers: 440"
  visudo -c >/dev/null 2>&1 && ok "visudo -c: sudoers valido" || warn "visudo -c reporto un problema"
fi
if [[ -d /etc/sudoers.d ]]; then
  chmod 750 /etc/sudoers.d && ok "/etc/sudoers.d: 750"
fi
if grep -RhsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -q .; then
  warn "hay reglas NOPASSWD en sudoers; revisar manualmente"
else
  ok "sin reglas NOPASSWD en sudoers"
fi

# ---------------- servicio de juguete ----------------
if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  kill "$(cat "$PIDFILE")" 2>/dev/null || true
  sleep 1
  kill -9 "$(cat "$PIDFILE")" 2>/dev/null || true
  rm -f "$PIDFILE"
  ok "servicio de juguete detenido"
else
  pkill -f 'python3 -m http.server 8080' 2>/dev/null && \
    ok "servicio de juguete detenido (pkill)" || ok "servicio de juguete no estaba activo"
  rm -f "$PIDFILE"
fi

echo
info "Verificacion rapida"
printf '  %-24s %s\n' "ss :8080" "$(ss -tlnH 'sport = :8080' 2>/dev/null | wc -l) listener(s)"
printf '  %-24s %s\n' "ss :2222" "$(ss -tlnH 'sport = :2222' 2>/dev/null | awk '{print $4}' | head -1)"
printf '  %-24s %s\n' "world-writable /etc" "$(find /etc -xdev -type f -perm -0002 2>/dev/null | wc -l) archivo(s)"
printf '  %-24s %s\n' "ufw" "$(ufw status 2>/dev/null | head -1)"
printf '  %-24s %s\n' "auditd" "$(systemctl is-active auditd 2>/dev/null || true)"
echo
info "Siguiente paso: sudo ./audit.sh (foto despues)"
