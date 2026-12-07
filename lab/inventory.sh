#!/usr/bin/env bash
# ============================================================
# inventory.sh - Inventario de evidencias (Proyecto 04)
#
# Reune las salidas de id, ss, systemctl, journalctl, ufw y
# sshd que pide el brief. No modifica nada.
#
# Uso:
#   sudo ./lab/inventory.sh
#   sudo ./lab/inventory.sh | sed -e "s/$(hostname)/lab-host/g" \
#       -e "s/$SUDO_USER/labuser/g" > docs/samples/inventario.txt
# ============================================================
set -uo pipefail

sec() { printf '\n===== %s =====\n' "$*"; }
run() { printf '\n$ %s\n' "$*"; bash -c "$*" 2>&1 || true; }

sec "Entorno"
run 'date -u "+%Y-%m-%dT%H:%M:%SZ"'
run 'id'
run 'uname -a'
run '. /etc/os-release; echo "$PRETTY_NAME"'

sec "Usuarios de juguete"
run 'getent passwd toy-ana toy-svc'
run 'id toy-ana; id toy-svc'
run 'getent group sudo'
run 'grep -RhsE "^[^#]*NOPASSWD" /etc/sudoers /etc/sudoers.d 2>/dev/null || echo "(sin NOPASSWD)"'

sec "Puertos y procesos"
run 'ss -tulpn'
run 'ps -eo user,pid,ppid,cmd --sort=user | grep -E "toy|http.server" | grep -v grep || echo "(sin procesos de juguete)"'

sec "Servicios"
run 'systemctl list-units --type=service --state=running --no-pager --no-legend'
run 'systemctl is-active ssh ufw auditd 2>/dev/null || true'

sec "Firewall"
run 'ufw status verbose 2>/dev/null || echo "(ufw no instalado)"'

sec "SSH efectivo"
run 'sshd -T 2>/dev/null | grep -Ei "^(listenaddress|port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords|maxauthtries|x11forwarding)" || echo "(sshd no instalado)"'

sec "Permisos"
run 'stat -c "%A %a %U:%G %n" /home/toy-ana /srv/toy-app/secret.txt /etc/toy-lab/open.conf /etc/sudoers 2>/dev/null || true'
run 'find /etc -xdev -type f -perm -0002 -print 2>/dev/null || true'
run 'find /home -maxdepth 1 -mindepth 1 -type d -printf "%m %u:%g %p\n" 2>/dev/null || true'

sec "Registros recientes"
run 'journalctl -n 40 --no-pager 2>/dev/null || echo "(journalctl no disponible)"'
run 'last -n 10 2>/dev/null || true'
