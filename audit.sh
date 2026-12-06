#!/usr/bin/env bash
# ============================================================
# audit.sh - Auditoria de hardening Linux (solo lectura)
# Proyecto 04 - Portafolio SOC L1 - Andres Herrera
# Uso: ./audit.sh
# ============================================================
set -uo pipefail

VERSION="1.5.1"

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_OK=$'\e[32m'; C_BAD=$'\e[31m'; C_WARN=$'\e[33m'; C_DIM=$'\e[90m'; C_OFF=$'\e[0m'
else
  C_OK=""; C_BAD=""; C_WARN=""; C_DIM=""; C_OFF=""
fi

STATUS=""
DETAIL=""
TOTAL=0; N_PASS=0; N_FAIL=0; N_WARN=0; N_SKIP=0
IS_ROOT=0
[[ ${EUID:-$(id -u)} -eq 0 ]] && IS_ROOT=1

pass() { STATUS="PASS"; DETAIL="$*"; }
fail() { STATUS="FAIL"; DETAIL="$*"; }
warn() { STATUS="WARN"; DETAIL="$*"; }
skip() { STATUS="SKIP"; DETAIL="$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

# Lee un parametro del kernel por sysctl y, si falla, directo de /proc/sys.
sysctl_get() {
  local key="$1" val
  val=$(sysctl -n "$key" 2>/dev/null) && { printf '%s' "$val"; return 0; }
  cat "/proc/sys/${key//.//}" 2>/dev/null
}

os_field() { sed -n "s/^$1=//p" /etc/os-release 2>/dev/null | head -1 | tr -d '"'; }

section() { printf '\n-- %s --\n' "$1"; }

report() {
  local id="$1" sev="$2" color="$C_OK"
  case "$STATUS" in
    FAIL) color="$C_BAD"; N_FAIL=$((N_FAIL + 1)) ;;
    WARN) color="$C_WARN"; N_WARN=$((N_WARN + 1)) ;;
    SKIP) color="$C_DIM"; N_SKIP=$((N_SKIP + 1)) ;;
    *)    N_PASS=$((N_PASS + 1)) ;;
  esac
  TOTAL=$((TOTAL + 1))
  printf '%-8s %-6s %s%-6s%s %s\n' "$id" "$sev" "$color" "$STATUS" "$C_OFF" "$DETAIL"
}

# ---------------- SISTEMA ----------------

check_SYS_01() {
  local id ver name
  id=$(os_field ID)
  ver=$(os_field VERSION_ID)
  name=$(os_field PRETTY_NAME)
  case "$id" in
    ubuntu)
      case "$ver" in
        22.04|24.04|26.04) pass "$name (kernel $(uname -r))" ;;
        *) warn "$name: fuera de las LTS soportadas" ;;
      esac
      ;;
    debian)
      case "$ver" in
        12|13) pass "$name (kernel $(uname -r))" ;;
        *) warn "$name: version no verificada" ;;
      esac
      ;;
    *) warn "${name:-SO desconocido}: revisar soporte" ;;
  esac
}

check_SYS_02() {
  if ! have apt-get; then skip "sin apt-get: no aplica"; return; fi
  local lists
  lists=$(find /var/lib/apt/lists -maxdepth 1 -type f ! -name 'lock' -print -quit 2>/dev/null)
  if [[ -z "$lists" ]]; then
    warn "listas de apt vacias: ejecutar 'sudo apt update'"; return
  fi
  local sim total sec
  sim=$(timeout 25 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null) \
    || { warn "no se pudo simular la actualizacion"; return; }
  total=$(grep -c '^Inst ' <<<"$sim" || true)
  sec=$(grep '^Inst ' <<<"$sim" | grep -ci 'security' || true)
  if [[ "${total:-0}" -eq 0 ]]; then
    pass "sin actualizaciones pendientes segun las listas actuales"
  else
    fail "$total paquetes actualizables ($sec de seguridad)"
  fi
}

check_SYS_03() {
  have dpkg || { skip "sin dpkg: no aplica"; return; }
  if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
    fail "unattended-upgrades no instalado"; return
  fi
  if grep -Eq 'Unattended-Upgrade[[:space:]]+"1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
    pass "unattended-upgrades instalado y habilitado"
  else
    warn "instalado pero sin actualizacion automatica habilitada"
  fi
}

check_SYS_04() {
  local sync="" s
  have timedatectl && sync=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
  if [[ "$sync" == "yes" ]]; then pass "reloj sincronizado por NTP"; return; fi
  for s in systemd-timesyncd chrony chronyd; do
    if systemctl is-active --quiet "$s" 2>/dev/null; then
      pass "servicio de hora activo: $s"; return
    fi
  done
  warn "sin sincronizacion NTP verificable${sync:+ (NTPSynchronized=$sync)}"
}

check_SYS_05() {
  local en n=0
  if [[ ! -e /sys/module/apparmor/parameters/enabled ]]; then
    skip "AppArmor no disponible en este kernel"; return
  fi
  en=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)
  if [[ "$en" == "Y" ]]; then
    have aa-status && n=$(aa-status --profiles 2>/dev/null | wc -l)
    pass "AppArmor habilitado (${n} perfiles cargados)"
  else
    fail "AppArmor presente pero deshabilitado"
  fi
}

# ---------------- ACCESOS ----------------

ssh_installed() {
  have sshd || { have dpkg && dpkg -s openssh-server >/dev/null 2>&1; }
}

# Devuelve el valor efectivo de una opcion de sshd. Primero intenta que sshd
# lo resuelva (incluye Include y defaults); si no hay permiso, parsea los
# archivos en orden: sshd_config.d/*.conf y despues sshd_config.
sshd_opt() {
  local opt="$1" val="" f
  if have sshd; then
    val=$(sshd -T 2>/dev/null | awk -v k="$opt" 'tolower($1)==k {print $2; exit}')
    if [[ -n "$val" ]]; then printf '%s' "$val"; return 0; fi
  fi
  local files=()
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [[ -r "$f" ]] && files+=("$f")
  done
  [[ -r /etc/ssh/sshd_config ]] && files+=(/etc/ssh/sshd_config)
  for f in "${files[@]}"; do
    val=$(awk -v k="$opt" 'tolower($1)==k && $1 !~ /^#/ {print $2; exit}' "$f")
    if [[ -n "$val" ]]; then printf '%s' "$val"; return 0; fi
  done
  return 1
}

check_ACC_01() {
  local roots n
  roots=$(awk -F: '$3==0 {print $1}' /etc/passwd | tr '\n' ' ')
  n=$(wc -w <<<"$roots")
  if [[ "$n" -eq 1 && "$roots" == "root " ]]; then
    pass "unico UID 0: root"
  else
    fail "varios UID 0: $roots"
  fi
}

check_ACC_02() {
  if [[ "$IS_ROOT" -ne 1 ]]; then skip "requiere root para leer /etc/shadow"; return; fi
  local empty
  empty=$(awk -F: '$2=="" {print $1}' /etc/shadow | tr '\n' ' ')
  if [[ -z "${empty// /}" ]]; then
    pass "ninguna cuenta con contrasena vacia"
  else
    fail "cuentas sin contrasena: $empty"
  fi
}

check_ACC_03() {
  ssh_installed || { skip "openssh-server no instalado"; return; }
  local v
  v=$(sshd_opt permitrootlogin) || { warn "no se pudo leer PermitRootLogin"; return; }
  case "${v,,}" in
    no) pass "PermitRootLogin no" ;;
    prohibit-password|without-password) warn "PermitRootLogin $v (clave permitida, password no)" ;;
    *) fail "PermitRootLogin $v" ;;
  esac
}

check_ACC_04() {
  ssh_installed || { skip "openssh-server no instalado"; return; }
  local v
  v=$(sshd_opt passwordauthentication) || { warn "no se pudo leer PasswordAuthentication"; return; }
  case "${v,,}" in
    no) pass "PasswordAuthentication no (solo claves)" ;;
    *) fail "PasswordAuthentication $v" ;;
  esac
}

check_ACC_05() {
  ssh_installed || { skip "openssh-server no instalado"; return; }
  local v
  v=$(sshd_opt permitemptypasswords) || { warn "no se pudo leer PermitEmptyPasswords"; return; }
  case "${v,,}" in
    no) pass "PermitEmptyPasswords no" ;;
    *) fail "PermitEmptyPasswords $v" ;;
  esac
}

check_ACC_06() {
  ssh_installed || { skip "openssh-server no instalado"; return; }
  local v
  v=$(sshd_opt maxauthtries) || { warn "no se pudo leer MaxAuthTries"; return; }
  if [[ "$v" =~ ^[0-9]+$ ]] && [[ "$v" -le 4 ]]; then
    pass "MaxAuthTries $v"
  else
    fail "MaxAuthTries $v (esperado <= 4)"
  fi
}

check_ACC_07() {
  local pam=0 deny=""
  grep -q 'pam_faillock' /etc/pam.d/common-auth 2>/dev/null && pam=1
  grep -q 'pam_tally2' /etc/pam.d/common-auth 2>/dev/null && pam=1
  if [[ -r /etc/security/faillock.conf ]]; then
    deny=$(awk -F= '/^[[:space:]]*deny[[:space:]]*=/ {gsub(/[[:space:]]/, "", $2); print $2}' \
      /etc/security/faillock.conf | tail -1)
  fi
  if [[ "$pam" -eq 1 ]]; then
    if [[ "$deny" =~ ^[0-9]+$ ]] && [[ "$deny" -le 5 ]]; then
      pass "pam_faillock activo (deny=$deny)"
    else
      warn "pam_faillock activo sin deny explicito <= 5"
    fi
  else
    fail "sin bloqueo por intentos fallidos (pam_faillock/pam_tally2)"
  fi
}

check_ACC_08() {
  local pam=0 minlen=""
  grep -q 'pam_pwquality' /etc/pam.d/common-password 2>/dev/null && pam=1
  if [[ -r /etc/security/pwquality.conf ]]; then
    minlen=$(awk -F= '/^[[:space:]]*minlen[[:space:]]*=/ {gsub(/[[:space:]]/, "", $2); print $2}' \
      /etc/security/pwquality.conf | tail -1)
  fi
  if [[ "$pam" -eq 1 && "$minlen" =~ ^[0-9]+$ && "$minlen" -ge 12 ]]; then
    pass "pam_pwquality activo (minlen=$minlen)"
  elif [[ "$pam" -eq 1 ]]; then
    warn "pam_pwquality activo (minlen=${minlen:-sin definir})"
  else
    fail "sin politica de calidad de contrasenas"
  fi
}

check_ACC_09() {
  local umask_ pmax pmin inact issues=()
  umask_=$(awk '$1=="UMASK" {print $2}' /etc/login.defs 2>/dev/null | tail -1)
  pmax=$(awk '$1=="PASS_MAX_DAYS" {print $2}' /etc/login.defs 2>/dev/null | tail -1)
  pmin=$(awk '$1=="PASS_MIN_DAYS" {print $2}' /etc/login.defs 2>/dev/null | tail -1)
  inact=$(awk '$1=="INACTIVE" {print $2}' /etc/login.defs 2>/dev/null | tail -1)
  [[ "$umask_" == "027" || "$umask_" == "077" ]] || issues+=("UMASK=${umask_:-?}")
  [[ "$pmax" =~ ^[0-9]+$ && "$pmax" -le 365 ]] || issues+=("PASS_MAX_DAYS=${pmax:-?}")
  [[ "$pmin" =~ ^[0-9]+$ && "$pmin" -ge 1 ]] || issues+=("PASS_MIN_DAYS=${pmin:-?}")
  [[ "$inact" =~ ^[0-9]+$ && "$inact" -le 30 ]] || issues+=("INACTIVE=${inact:-?}")
  if [[ ${#issues[@]} -eq 0 ]]; then
    pass "UMASK=$umask_ PASS_MAX_DAYS=$pmax INACTIVE=$inact"
  else
    fail "ajustar: ${issues[*]}"
  fi
}

check_ACC_10() {
  local members nopass="" n=0
  members=$(getent group sudo 2>/dev/null | awk -F: '{print $4}')
  if [[ "$IS_ROOT" -eq 1 ]]; then
    nopass=$(grep -RhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -3)
  fi
  if [[ -n "$nopass" ]]; then
    fail "reglas NOPASSWD: $(tr '\n' ' ' <<<"$nopass")"; return
  fi
  if [[ -n "$members" ]]; then
    n=$(tr ',' '\n' <<<"$members" | grep -c .)
  fi
  if [[ "$n" -le 3 ]]; then
    pass "grupo sudo con $n integrantes"
  else
    warn "grupo sudo con $n integrantes: revisar minimo privilegio"
  fi
}

# ---------------- RED ----------------

check_NET_01() {
  if [[ "$IS_ROOT" -ne 1 ]]; then skip "requiere root para consultar el firewall"; return; fi
  if have ufw; then
    local st
    st=$(ufw status 2>/dev/null | head -1)
    # "Status: inactive" tambien contiene "active": comparar exacto.
    if [[ "$st" == "Status: active" ]]; then
      pass "ufw activo"; return
    fi
  fi
  if have nft; then
    local n
    n=$(nft list ruleset 2>/dev/null | grep -cE '^[[:space:]]*(table|chain|rule)' || true)
    if [[ "${n:-0}" -gt 0 ]]; then pass "nftables con $n lineas de reglas"; return; fi
  fi
  if have iptables; then
    local n
    n=$(iptables -S 2>/dev/null | grep -vcE '^-P (INPUT|FORWARD|OUTPUT) ACCEPT$' || true)
    if [[ "${n:-0}" -gt 0 ]]; then pass "iptables con $n reglas propias"; return; fi
  fi
  fail "sin firewall activo (ufw/nftables/iptables)"
}

check_NET_02() {
  have ss || { skip "ss no disponible"; return; }
  local exposed n
  exposed=$(ss -tulpnH 2>/dev/null \
    | awk '$5 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {print $1"/"$5}' | sort -u)
  if [[ -z "$exposed" ]]; then
    pass "sin puertos TCP/UDP escuchando en todas las interfaces"
  else
    n=$(wc -l <<<"$exposed")
    warn "$n puertos expuestos: $(tr '\n' ' ' <<<"$exposed")"
  fi
}

check_NET_03() {
  local v
  v=$(sysctl_get net.ipv4.ip_forward)
  if [[ -z "$v" ]]; then skip "net.ipv4.ip_forward no disponible"; return; fi
  if [[ "$v" == "0" ]]; then
    pass "net.ipv4.ip_forward = 0"
  else
    fail "net.ipv4.ip_forward = $v (esperado 0)"
  fi
}

check_NET_04() {
  local a d
  a=$(sysctl_get net.ipv4.conf.all.accept_redirects)
  d=$(sysctl_get net.ipv4.conf.default.accept_redirects)
  if [[ "${a:-1}" == "0" && "${d:-1}" == "0" ]]; then
    pass "accept_redirects all=0 default=0"
  else
    fail "accept_redirects all=${a:-?} default=${d:-?} (esperado 0)"
  fi
}

check_NET_05() {
  local a d
  a=$(sysctl_get net.ipv4.conf.all.accept_source_route)
  d=$(sysctl_get net.ipv4.conf.default.accept_source_route)
  if [[ "${a:-1}" == "0" && "${d:-1}" == "0" ]]; then
    pass "accept_source_route all=0 default=0"
  else
    fail "accept_source_route all=${a:-?} default=${d:-?} (esperado 0)"
  fi
}

check_NET_06() {
  local a d
  a=$(sysctl_get net.ipv4.conf.all.rp_filter)
  d=$(sysctl_get net.ipv4.conf.default.rp_filter)
  if [[ "$a" =~ ^[0-9]+$ && "$d" =~ ^[0-9]+$ && "$a" -ge 1 && "$d" -ge 1 ]]; then
    pass "rp_filter all=$a default=$d"
  else
    fail "rp_filter all=${a:-?} default=${d:-?} (esperado 1)"
  fi
}

check_NET_07() {
  local v
  v=$(sysctl_get net.ipv4.tcp_syncookies)
  if [[ -z "$v" ]]; then skip "net.ipv4.tcp_syncookies no disponible"; return; fi
  if [[ "$v" == "1" ]]; then
    pass "net.ipv4.tcp_syncookies = 1"
  else
    fail "net.ipv4.tcp_syncookies = $v (esperado 1)"
  fi
}

check_NET_08() {
  local ports=() pkgs=() p pkg
  if have ss; then
    for p in 21 23 69 512 513 514; do
      if ss -tulnH 2>/dev/null | awk '{print $5}' | grep -qE "[:.]$p\$"; then
        ports+=("$p")
      fi
    done
  fi
  for pkg in telnetd rsh-server tftpd-hpa vsftpd; do
    if have dpkg && dpkg -s "$pkg" >/dev/null 2>&1; then pkgs+=("$pkg"); fi
  done
  if [[ ${#ports[@]} -gt 0 ]]; then
    fail "puertos inseguros en escucha: ${ports[*]}"
  elif [[ ${#pkgs[@]} -gt 0 ]]; then
    warn "paquetes inseguros instalados: ${pkgs[*]}"
  else
    pass "sin servicios inseguros (telnet/rsh/tftp/ftp)"
  fi
}

# ---------------- ARCHIVOS ----------------

check_FS_01() {
  local mode owner group
  read -r mode owner group <<<"$(stat -c '%a %U %G' /etc/shadow 2>/dev/null)"
  if [[ ! "$mode" =~ ^[0-7]{3,4}$ ]]; then skip "no se pudo leer /etc/shadow"; return; fi
  local grp=${mode: -2:1} oth=${mode: -1}
  if [[ "$oth" == "0" && $((8#$grp & 2)) -eq 0 && "$owner" == "root" ]]; then
    pass "/etc/shadow $mode $owner:$group"
  else
    fail "/etc/shadow $mode $owner:$group (esperado 640 root:shadow o mas restrictivo)"
  fi
}

check_FS_02() {
  local spec path exp m bad=()
  for spec in /etc/passwd:644 /etc/group:644 /etc/gshadow:640; do
    path=${spec%%:*}
    exp=${spec##*:}
    m=$(stat -c %a "$path" 2>/dev/null) || { bad+=("$path ausente"); continue; }
    [[ "$m" == "$exp" ]] || bad+=("$path=$m")
  done
  if [[ ${#bad[@]} -eq 0 ]]; then
    pass "passwd 644, group 644, gshadow 640"
  else
    fail "${bad[*]}"
  fi
}

check_FS_03() {
  local m
  m=$(stat -c %a /tmp 2>/dev/null)
  if [[ "$m" == "1777" ]]; then
    pass "/tmp con sticky bit (1777)"
  else
    fail "/tmp $m (esperado 1777)"
  fi
}

check_FS_04() {
  local n out
  out=$(find /etc -xdev -type f -perm -0002 2>/dev/null | head -5)
  n=$(find /etc -xdev -type f -perm -0002 2>/dev/null | wc -l)
  if [[ "$n" -eq 0 ]]; then
    pass "sin archivos world-writable en /etc"
  else
    fail "$n archivos world-writable en /etc: $(tr '\n' ' ' <<<"$out")"
  fi
}

check_FS_05() {
  local d m oth bad=()
  for d in /home/*/; do
    [[ -d "$d" ]] || continue
    m=$(stat -c %a "$d" 2>/dev/null)
    oth=${m: -1}
    [[ "$oth" == "0" ]] || bad+=("$(basename "$d")=$m")
  done
  if [[ ${#bad[@]} -eq 0 ]]; then
    pass "homes sin permisos para otros usuarios"
  else
    warn "homes accesibles por otros: ${bad[*]}"
  fi
}

check_FS_06() {
  local known=" at chfn chsh cron crontab dbus-daemon-launch-helper expiry fusermount fusermount3 gpasswd kmod mount newgrp passwd pkexec pppd postdrop procmail sendmail sg su sudo ssh-agent ssh-keysign systemd-coredump umount unix_chkpwd wall write Xorg chrome-sandbox snap-confine ntfs-3g apt-update utempter polkit-agent-helper-1 chage pam_extrausers_chkpwd "
  local f name unexpected=()
  while IFS= read -r f; do
    name=$(basename "$f")
    [[ "$known" == *" $name "* ]] || unexpected+=("$f")
  done < <(timeout 60 find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null)
  if [[ ${#unexpected[@]} -eq 0 ]]; then
    pass "sin binarios SUID/SGID fuera de la linea base"
  else
    warn "${#unexpected[@]} SUID/SGID a revisar: $(printf '%s ' "${unexpected[@]:0:5}")"
  fi
}

# ---------------- KERNEL ----------------

check_KRN_01() {
  local v
  v=$(sysctl_get kernel.randomize_va_space)
  if [[ "${v:-0}" == "2" ]]; then
    pass "ASLR completo (randomize_va_space=2)"
  elif [[ "${v:-0}" == "1" ]]; then
    warn "ASLR parcial (randomize_va_space=1, esperado 2)"
  else
    fail "ASLR deshabilitado (randomize_va_space=${v:-?}, esperado 2)"
  fi
}

check_KRN_02() {
  local v
  v=$(sysctl_get kernel.dmesg_restrict)
  if [[ "${v:-0}" == "1" ]]; then
    pass "dmesg restringido a root (dmesg_restrict=1)"
  else
    fail "dmesg legible por usuarios (dmesg_restrict=${v:-?}, esperado 1)"
  fi
}

check_KRN_03() {
  local v
  v=$(sysctl_get kernel.kptr_restrict)
  if [[ "$v" =~ ^[0-9]+$ ]] && (( v >= 1 )); then
    pass "punteros del kernel ocultos (kptr_restrict=$v)"
  else
    fail "punteros del kernel expuestos (kptr_restrict=${v:-?}, esperado 1 o 2)"
  fi
}

check_KRN_04() {
  local v
  v=$(sysctl_get kernel.yama.ptrace_scope)
  if [[ -z "$v" ]]; then
    skip "kernel sin Yama (ptrace_scope no disponible)"
  elif [[ "$v" =~ ^[0-9]+$ ]] && (( v >= 1 )); then
    pass "ptrace restringido (yama.ptrace_scope=$v)"
  else
    fail "ptrace sin restriccion (yama.ptrace_scope=${v:-?}, esperado >= 1)"
  fi
}

check_KRN_05() {
  local v
  v=$(sysctl_get fs.suid_dumpable)
  if [[ "${v:-1}" == "0" ]]; then
    pass "core dumps de binarios SUID deshabilitados (suid_dumpable=0)"
  else
    fail "core dumps de binarios SUID habilitados (suid_dumpable=${v:-?}, esperado 0)"
  fi
}

# ---------------- AUDITORIA / LOG ----------------

check_LOG_01() {
  local storage="" dir=0
  [[ -d /var/log/journal ]] && dir=1
  if [[ -r /etc/systemd/journald.conf ]]; then
    storage=$(awk -F= '/^[[:space:]]*Storage[[:space:]]*=/ {gsub(/[[:space:]]/, "", $2); print tolower($2)}' /etc/systemd/journald.conf | tail -1)
  fi
  if [[ "$storage" == "persistent" || "$dir" -eq 1 ]]; then
    pass "journald con almacenamiento persistente"
  else
    fail "journald volatil (Storage=${storage:-auto}, sin /var/log/journal)"
  fi
}

check_LOG_02() {
  if ! have auditctl && ! have auditd; then
    fail "auditd no instalado (sin auditoria del kernel)"
  elif systemctl is-active --quiet auditd 2>/dev/null; then
    pass "auditd instalado y activo"
  else
    fail "auditd instalado pero inactivo"
  fi
}

check_LOG_03() {
  if ! have rsyslogd && ! dpkg -s rsyslog >/dev/null 2>&1; then
    fail "rsyslog no instalado (sin syslog clasico)"
  elif systemctl is-active --quiet rsyslog 2>/dev/null; then
    pass "rsyslog instalado y activo"
  else
    fail "rsyslog instalado pero inactivo"
  fi
}

check_LOG_04() {
  if ! have logrotate; then
    fail "logrotate no instalado (sin rotacion de logs)"
  elif [[ -f /etc/logrotate.conf ]]; then
    pass "logrotate configurado (/etc/logrotate.conf)"
  else
    warn "logrotate presente sin configuracion central"
  fi
}

summary() {
  local score=0
  printf '\nResumen: %d controles | PASS %d | FAIL %d | WARN %d | SKIP %d\n' \
    "$TOTAL" "$N_PASS" "$N_FAIL" "$N_WARN" "$N_SKIP"
  if [[ $((N_PASS + N_FAIL)) -gt 0 ]]; then
    score=$((100 * N_PASS / (N_PASS + N_FAIL)))
  fi
  printf 'Cumplimiento (PASS sobre PASS+FAIL): %d%%\n' "$score"
  [[ "$N_FAIL" -eq 0 ]]
}

main() {
  printf 'audit.sh %s - %s\n' "$VERSION" "$(os_field PRETTY_NAME)"
  printf 'Host: %s | Kernel: %s | Usuario: %s | Root: %s\n\n' \
    "$(hostname)" "$(uname -r)" "$(id -un)" "$([[ "$IS_ROOT" -eq 1 ]] && echo si || echo no)"
  printf '%-8s %-6s %-6s %s\n' "ID" "SEV" "ESTADO" "DETALLE"

  section "SISTEMA"
  check_SYS_01; report "SYS-01" "MEDIA"
  check_SYS_02; report "SYS-02" "ALTA"
  check_SYS_03; report "SYS-03" "MEDIA"
  check_SYS_04; report "SYS-04" "BAJA"
  check_SYS_05; report "SYS-05" "MEDIA"

  section "ACCESOS"
  check_ACC_01; report "ACC-01" "ALTA"
  check_ACC_02; report "ACC-02" "ALTA"
  check_ACC_03; report "ACC-03" "ALTA"
  check_ACC_04; report "ACC-04" "ALTA"
  check_ACC_05; report "ACC-05" "ALTA"
  check_ACC_06; report "ACC-06" "MEDIA"
  check_ACC_07; report "ACC-07" "MEDIA"
  check_ACC_08; report "ACC-08" "MEDIA"
  check_ACC_09; report "ACC-09" "MEDIA"
  check_ACC_10; report "ACC-10" "MEDIA"

  section "RED"
  check_NET_01; report "NET-01" "ALTA"
  check_NET_02; report "NET-02" "MEDIA"
  check_NET_03; report "NET-03" "MEDIA"
  check_NET_04; report "NET-04" "MEDIA"
  check_NET_05; report "NET-05" "MEDIA"
  check_NET_06; report "NET-06" "BAJA"
  check_NET_07; report "NET-07" "BAJA"
  check_NET_08; report "NET-08" "ALTA"

  section "ARCHIVOS"
  check_FS_01; report "FS-01" "ALTA"
  check_FS_02; report "FS-02" "MEDIA"
  check_FS_03; report "FS-03" "MEDIA"
  check_FS_04; report "FS-04" "MEDIA"
  check_FS_05; report "FS-05" "MEDIA"
  check_FS_06; report "FS-06" "BAJA"

  section "KERNEL"
  check_KRN_01; report "KRN-01" "ALTA"
  check_KRN_02; report "KRN-02" "MEDIA"
  check_KRN_03; report "KRN-03" "MEDIA"
  check_KRN_04; report "KRN-04" "MEDIA"
  check_KRN_05; report "KRN-05" "MEDIA"

  section "AUDITORIA / LOG"
  check_LOG_01; report "LOG-01" "MEDIA"
  check_LOG_02; report "LOG-02" "ALTA"
  check_LOG_03; report "LOG-03" "MEDIA"
  check_LOG_04; report "LOG-04" "BAJA"

  summary
}

main "$@"
