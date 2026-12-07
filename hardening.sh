#!/usr/bin/env bash
# ============================================================
# hardening.sh - Remediacion reversible (Proyecto 04)
# Solo toca parametros sysctl y /etc/login.defs.
# PAM, firewall, auditd y paquetes quedan como paso manual.
#
# Uso:
#   sudo ./hardening.sh              # plan (no cambia nada)
#   sudo ./hardening.sh --apply      # aplica cambios + backup
#   sudo ./hardening.sh --rollback   # restaura el ultimo backup
# ============================================================
set -uo pipefail

VERSION="0.1.3"
# Los backups van al filesystem Linux: /mnt/c (DrvFs) no preserva permisos
# y un rollback podria restaurar /etc/login.defs como 777.
BACKUP_ROOT="${HARDENING_BACKUP_DIR:-/var/backups/linux-hardening-audit}"
SYSCTL_FILE="/etc/sysctl.d/99-hardening.conf"
LOGIN_DEFS="/etc/login.defs"

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_OK=$'\e[32m'; C_BAD=$'\e[31m'; C_WARN=$'\e[33m'; C_B=$'\e[1m'; C_OFF=$'\e[0m'
else
  C_OK=""; C_BAD=""; C_WARN=""; C_B=""; C_OFF=""
fi

ok()   { printf '%s%s%s\n' "$C_OK" "$*" "$C_OFF"; }
warn() { printf '%s%s%s\n' "$C_WARN" "$*" "$C_OFF"; }
die()  { printf '%sERROR:%s %s\n' "$C_BAD" "$C_OFF" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Uso:
  sudo ./hardening.sh              # plan (no cambia nada)
  sudo ./hardening.sh --apply      # aplica cambios + backup
  sudo ./hardening.sh --rollback   # restaura el ultimo backup
EOF
}

MODE="dryrun"
case "${1:-}" in
  ""|--dry-run) MODE="dryrun" ;;
  --apply)      MODE="apply" ;;
  --rollback)   MODE="rollback" ;;
  -h|--help)    usage; exit 0 ;;
  *)            die "opcion desconocida: $1 (use --help)" ;;
esac

if [[ "$MODE" != "dryrun" && ${EUID:-$(id -u)} -ne 0 ]]; then
  die "ejecutar con sudo: sudo ./hardening.sh ${1:-}"
fi

SYSCTL_ITEMS=(
  "net.ipv4.conf.all.accept_redirects=0"
  "net.ipv4.conf.default.accept_redirects=0"
  "net.ipv4.conf.all.accept_source_route=0"
  "net.ipv4.conf.default.accept_source_route=0"
  "kernel.dmesg_restrict=1"
)
LOGIN_ITEMS=(
  "UMASK 027"
  "PASS_MAX_DAYS 90"
  "PASS_MIN_DAYS 1"
  "PASS_WARN_AGE 7"
  "INACTIVE 30"
)

# ---------------- rollback ----------------
if [[ "$MODE" == "rollback" ]]; then
  # Solo los backups de hardening.sh sirven: los del laboratorio (lab-*) no
  # tienen MANIFEST. Elegir el ultimo que si lo tenga.
  latest=""
  while IFS= read -r d; do
    [[ -f "$d/MANIFEST" || -f "$d/ABSENT" ]] && latest="$d"
  done < <(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort)
  [[ -n "$latest" ]] || die "no hay backups de hardening.sh en $BACKUP_ROOT"
  ok "Restaurando desde: $latest"
  manifest="$latest/MANIFEST"
  absent="$latest/ABSENT"
  restored=0
  if [[ -f "$manifest" ]]; then
    while IFS=$'\t' read -r src dest; do
      [[ -n "$src" && -f "$dest" ]] || continue
      cp -a "$dest" "$src" && restored=$((restored + 1)) && ok "restaurado: $src"
    done < "$manifest"
  fi
  if [[ -f "$absent" ]]; then
    while IFS= read -r src; do
      [[ -n "$src" ]] || continue
      rm -f "$src" && restored=$((restored + 1)) && ok "eliminado (no existia antes): $src"
    done < "$absent"
  fi
  sysctl --system >/dev/null 2>&1 || warn "no se pudo recargar sysctl"
  # Borrar el drop-in no revierte los valores en runtime: se guardan al aplicar
  # y se reaplican aca, despues de recargar el resto de la configuracion.
  runtime="$latest/SYSCTL_RUNTIME"
  if [[ -f "$runtime" ]]; then
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      key="${line%%=*}"; val="${line#*=}"
      if sysctl -w "$key=$val" >/dev/null 2>&1; then
        ok "sysctl restaurado: $key=$val"
      else
        warn "no se pudo restaurar $key=$val (revisar a mano)"
      fi
    done < "$runtime"
  else
    warn "backup sin SYSCTL_RUNTIME: los sysctl aplicados siguen activos hasta reiniciar"
  fi
  if [[ "$restored" -eq 0 ]]; then
    warn "el backup no tenia archivos para restaurar"
  else
    ok "Rollback completo ($restored archivos). Revisa con: ./audit.sh"
  fi
  exit 0
fi

# ---------------- helpers ----------------
kv_get() { awk -v k="$1" '$1==k {print $2; exit}' "$2" 2>/dev/null; }

apply_kv() {
  local file="$1" key="$2" val="$3" tmp
  tmp=$(mktemp) || die "no se pudo crear archivo temporal"
  awk -v k="$key" -v v="$val" '
    $1==k { print k "\t" v; found=1; next }
    { print }
    END { if (!found) print k "\t" v }
  ' "$file" > "$tmp" || die "no se pudo escribir el temporal de $file"
  # mktemp crea 600: conservar modo y dueno del archivo original.
  chmod --reference="$file" "$tmp" 2>/dev/null || true
  chown --reference="$file" "$tmp" 2>/dev/null || true
  mv "$tmp" "$file" || die "no se pudo reemplazar $file"
}

backup_once() {
  local src="$1" dest
  mkdir -p "$BACKUP_DIR"
  if [[ -f "$MANIFEST" ]] && cut -f1 "$MANIFEST" | grep -qxF "$src"; then
    return 0
  fi
  if [[ -e "$src" ]]; then
    dest="$BACKUP_DIR/$(printf '%s' "$src" | sed 's#^/##; s#/#__#g')"
    cp -a "$src" "$dest" || die "no se pudo respaldar $src"
    printf '%s\t%s\n' "$src" "$dest" >> "$MANIFEST"
  else
    printf '%s\n' "$src" >> "$ABSENT"
  fi
}

# ---------------- plan ----------------
printf '%shardening.sh %s%s - modo: %s%s%s\n\n' "$C_B" "$VERSION" "$C_OFF" "$C_B" "$MODE" "$C_OFF"

planned=0

printf '%s1) Kernel y red (%s)%s\n' "$C_B" "$SYSCTL_FILE" "$C_OFF"
sysctl_dirty=0
for item in "${SYSCTL_ITEMS[@]}"; do
  key="${item%%=*}"; want="${item#*=}"
  cur=$(sysctl -n "$key" 2>/dev/null)
  if [[ "$cur" == "$want" ]]; then
    ok "  ya cumple   $key=$want"
  else
    warn "  cambiar     $key: ${cur:-?} -> $want"
    sysctl_dirty=1; planned=$((planned + 1))
  fi
done

printf '\n%s2) Politica de contrasenas (%s)%s\n' "$C_B" "$LOGIN_DEFS" "$C_OFF"
login_dirty=0
for item in "${LOGIN_ITEMS[@]}"; do
  key="${item%% *}"; want="${item#* }"
  cur=$(kv_get "$key" "$LOGIN_DEFS")
  if [[ "$cur" == "$want" ]]; then
    ok "  ya cumple   $key=$want"
  else
    warn "  cambiar     $key: ${cur:-?} -> $want"
    login_dirty=1; planned=$((planned + 1))
  fi
done

# ---------------- apply ----------------
if [[ "$MODE" == "apply" ]]; then
  BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
  MANIFEST="$BACKUP_DIR/MANIFEST"
  ABSENT="$BACKUP_DIR/ABSENT"

  if [[ "$sysctl_dirty" -eq 1 ]]; then
    backup_once "$SYSCTL_FILE"
    # Guardar los valores de runtime: si el archivo no existia, borrarlo en el
    # rollback no alcanza para volver al estado anterior.
    for item in "${SYSCTL_ITEMS[@]}"; do
      key="${item%%=*}"
      printf '%s=%s\n' "$key" "$(sysctl -n "$key" 2>/dev/null)"
    done > "$BACKUP_DIR/SYSCTL_RUNTIME" || die "no se pudo guardar SYSCTL_RUNTIME"
    {
      printf '# Proyecto 04 - hardening base (generado por hardening.sh)\n'
      for item in "${SYSCTL_ITEMS[@]}"; do
        printf '%s = %s\n' "${item%%=*}" "${item#*=}"
      done
    } > "$SYSCTL_FILE" || die "no se pudo escribir $SYSCTL_FILE"
    sysctl --system >/dev/null 2>&1 || warn "sysctl --system devolvio un aviso"
  fi

  if [[ "$login_dirty" -eq 1 ]]; then
    backup_once "$LOGIN_DEFS"
    for item in "${LOGIN_ITEMS[@]}"; do
      apply_kv "$LOGIN_DEFS" "${item%% *}" "${item#* }"
    done
  fi

  printf '\n%sVerificacion%s\n' "$C_B" "$C_OFF"
  failed=0
  for item in "${SYSCTL_ITEMS[@]}"; do
    key="${item%%=*}"; want="${item#*=}"
    cur=$(sysctl -n "$key" 2>/dev/null)
    if [[ "$cur" == "$want" ]]; then
      ok "  $key=$cur"
    else
      warn "  $key=${cur:-?} (no tomo el valor; puede ser limite del kernel/WSL)"
      failed=1
    fi
  done
  for item in "${LOGIN_ITEMS[@]}"; do
    key="${item%% *}"; want="${item#* }"
    cur=$(kv_get "$key" "$LOGIN_DEFS")
    if [[ "$cur" == "$want" ]]; then
      ok "  $key=$cur"
    else
      warn "  $key=${cur:-?} (no quedo el valor esperado)"
      failed=1
    fi
  done
  if [[ "$planned" -eq 0 ]]; then
    ok "  nada que cambiar: el sistema ya cumple estos controles"
  fi
  printf '\nBackup (si hubo cambios): %s\n' "${BACKUP_DIR:-ninguno}"
  [[ "$failed" -eq 0 ]] || warn "Algun parametro no quedo aplicado. Revisar arriba."
fi

# ---------------- pendiente manual ----------------
printf '\n%sPendiente (manual, este script no lo toca)%s\n' "$C_B" "$C_OFF"
cat <<'EOF'
  SYS-02  sudo apt update && sudo apt upgrade
  SYS-05  AppArmor: limite del lab en WSL (no se puede habilitar)
  ACC-07  pam_faillock: editar /etc/pam.d/common-auth + /etc/security/faillock.conf
  ACC-08  pam_pwquality: sudo apt install libpam-pwquality
  NET-01  firewall: sudo apt install ufw && sudo ufw default deny incoming && sudo ufw enable
  LOG-02  auditd: sudo apt install auditd && sudo systemctl enable --now auditd
EOF

if [[ "$MODE" == "dryrun" ]]; then
  printf '\nEsto fue un plan (%d cambios). Aplicar con: sudo ./hardening.sh --apply\n' "$planned"
else
  printf '\nListo. Revisa con: ./audit.sh\n'
fi
