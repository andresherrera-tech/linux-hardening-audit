#!/usr/bin/env bash
# ============================================================
# audit.sh - Auditoria de hardening Linux (solo lectura)
# Proyecto 04 - Portafolio SOC L1 - Andres Herrera
# Uso: ./audit.sh [--explain]
#   --explain  agrega dos lineas por control: riesgo y como se arregla
# ============================================================
set -uo pipefail

VERSION="1.6.0"
EXPLAIN=0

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

# Texto de --explain: riesgo que cubre cada control y como se corrige.
declare -A E_RIESGO E_ARREGLO
E_RIESGO[SYS-01]="un SO sin soporte deja de recibir parches de seguridad"
E_ARREGLO[SYS-01]="usar una LTS soportada y planear la migracion"
E_RIESGO[SYS-02]="paquetes sin actualizar acumulan vulnerabilidades conocidas"
E_ARREGLO[SYS-02]="sudo apt update && sudo apt upgrade"
E_RIESGO[SYS-03]="los parches de seguridad no se instalan solos"
E_ARREGLO[SYS-03]="instalar unattended-upgrades y habilitarlo"
E_RIESGO[SYS-04]="un reloj desviado rompe logs, TLS y tickets de autenticacion"
E_ARREGLO[SYS-04]="habilitar systemd-timesyncd o chrony"
E_RIESGO[SYS-05]="sin AppArmor un proceso comprometido no queda confinado"
E_ARREGLO[SYS-05]="instalar apparmor, habilitar el LSM y cargar perfiles"
E_RIESGO[ACC-01]="cualquier otra cuenta con UID 0 es root encubierto"
E_ARREGLO[ACC-01]="dejar solo root con UID 0 y revisar /etc/passwd"
E_RIESGO[ACC-02]="una cuenta sin contrasena entra sin autenticarse"
E_ARREGLO[ACC-02]="sudo passwd -l <cuenta> para bloquearla"
E_RIESGO[ACC-03]="habilitar root por SSH amplifica la fuerza bruta"
E_ARREGLO[ACC-03]="PermitRootLogin no en sshd_config"
E_RIESGO[ACC-04]="la contrasena por SSH es blanco de diccionario"
E_ARREGLO[ACC-04]="PasswordAuthentication no y autenticacion por clave"
E_RIESGO[ACC-05]="una contrasena vacia permite login directo"
E_ARREGLO[ACC-05]="PermitEmptyPasswords no"
E_RIESGO[ACC-06]="muchos intentos por conexion facilitan adivinar claves"
E_ARREGLO[ACC-06]="MaxAuthTries 4 o menos"
E_RIESGO[ACC-07]="sin bloqueo se pueden probar credenciales sin limite"
E_ARREGLO[ACC-07]="instalar libpam-modules y configurar pam_faillock deny=5"
E_RIESGO[ACC-08]="contrasenas debiles caen por ataque de diccionario"
E_ARREGLO[ACC-08]="pam_pwquality con minlen=12 y complejidad"
E_RIESGO[ACC-09]="un umask amplio y claves sin caducidad dejan cuentas debiles"
E_ARREGLO[ACC-09]="UMASK 027, PASS_MAX_DAYS 90 e INACTIVE 30 en login.defs"
E_RIESGO[ACC-10]="muchos sudoers o NOPASSWD amplian el impacto de un robo"
E_ARREGLO[ACC-10]="reducir el grupo sudo y exigir contrasena"
E_RIESGO[NET-01]="sin firewall cualquier puerto queda expuesto"
E_ARREGLO[NET-01]="ufw default deny incoming y ufw enable"
E_RIESGO[NET-02]="servicios escuchando en todas las interfaces"
E_ARREGLO[NET-02]="bindear a 127.0.0.1 o cerrar el puerto"
E_RIESGO[NET-03]="el forwarding convierte el host en router de un atacante"
E_ARREGLO[NET-03]="net.ipv4.ip_forward=0"
E_RIESGO[NET-04]="los redirects ICMP permiten manipular rutas"
E_ARREGLO[NET-04]="accept_redirects=0 en all y default"
E_RIESGO[NET-05]="el source routing permite saltar el camino previsto"
E_ARREGLO[NET-05]="accept_source_route=0 en all y default"
E_RIESGO[NET-06]="sin rp_filter se acepta trafico con origen falsificado"
E_ARREGLO[NET-06]="rp_filter=1 en all y default"
E_RIESGO[NET-07]="sin syncookies un SYN flood agota la tabla de conexiones"
E_ARREGLO[NET-07]="net.ipv4.tcp_syncookies=1"
E_RIESGO[NET-08]="telnet, rsh y ftp viajan sin cifrar"
E_ARREGLO[NET-08]="desinstalarlos y usar ssh o sftp"
E_RIESGO[FS-01]="un shadow legible expone los hashes de contrasena"
E_ARREGLO[FS-01]="chmod 640 root:shadow /etc/shadow"
E_RIESGO[FS-02]="passwd o group escribibles permiten escalar privilegios"
E_ARREGLO[FS-02]="chmod 644 /etc/passwd /etc/group y 640 /etc/gshadow"
E_RIESGO[FS-03]="un /tmp sin sticky bit permite borrar archivos ajenos"
E_ARREGLO[FS-03]="chmod 1777 /tmp"
E_RIESGO[FS-04]="un archivo world-writable en /etc se puede alterar"
E_ARREGLO[FS-04]="chmod o-w y revisar el dueno del archivo"
E_RIESGO[FS-05]="un home abierto deja leer datos de otro usuario"
E_ARREGLO[FS-05]="chmod 750 en cada home y revisar grupos"
E_RIESGO[FS-06]="un SUID fuera de la linea base es una puerta a root"
E_ARREGLO[FS-06]="revisar con dpkg -S y quitar el bit con chmod u-s"
E_RIESGO[KRN-01]="sin ASLR es mas facil explotar errores de memoria"
E_ARREGLO[KRN-01]="kernel.randomize_va_space=2"
E_RIESGO[KRN-02]="dmesg filtra direcciones y datos del kernel"
E_ARREGLO[KRN-02]="kernel.dmesg_restrict=1"
E_RIESGO[KRN-03]="los punteros del kernel facilitan un exploit"
E_ARREGLO[KRN-03]="kernel.kptr_restrict=1"
E_RIESGO[KRN-04]="ptrace libre permite inyectar en otros procesos"
E_ARREGLO[KRN-04]="kernel.yama.ptrace_scope=1"
E_RIESGO[KRN-05]="un core dump de un SUID puede filtrar secretos"
E_ARREGLO[KRN-05]="fs.suid_dumpable=0"
E_RIESGO[LOG-01]="un journal volatil pierde evidencia al reiniciar"
E_ARREGLO[LOG-01]="Storage=persistent y crear /var/log/journal"
E_RIESGO[LOG-02]="sin auditd no hay traza de syscalls ni de cambios"
E_ARREGLO[LOG-02]="instalar auditd y habilitarlo (requiere kernel con audit)"
E_RIESGO[LOG-03]="sin syslog clasico se pierden logs de servicios"
E_ARREGLO[LOG-03]="instalar rsyslog y habilitarlo"
E_RIESGO[LOG-04]="logs sin rotacion llenan el disco"
E_ARREGLO[LOG-04]="instalar logrotate y revisar /etc/logrotate.conf"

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
  if [[ "$EXPLAIN" -eq 1 ]]; then
    printf '         %sRiesgo: %s%s\n' "$C_DIM" "${E_RIESGO[$id]:-sin descripcion}" "$C_OFF"
    printf '         %sArreglo: %s%s\n' "$C_DIM" "${E_ARREGLO[$id]:-sin descripcion}" "$C_OFF"
  fi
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
  local ufw_note=""
  if have ufw; then
    local st def
    st=$(ufw status verbose 2>/dev/null | head -3)
    # "Status: inactive" tambien contiene "active": comparar la linea exacta.
    if grep -q '^Status: active' <<<"$st"; then
      def=$(grep '^Default:' <<<"$st")
      if [[ "$def" == *"deny (incoming)"* || "$def" == *"reject (incoming)"* ]]; then
        pass "ufw activo con default incoming deny"; return
      fi
      ufw_note="ufw activo pero con politica por defecto permisiva"
    fi
  fi
  # nftables cuenta solo si la cadena base de input tiene politica de bloqueo:
  # los nombres ufw-reject-* o una tabla vacia no filtran nada.
  if have nft; then
    if nft list ruleset 2>/dev/null | grep -qE 'hook input[^;]*policy (drop|reject)'; then
      pass "nftables con politica drop/reject en input"; return
    fi
  fi
  if have iptables; then
    if iptables -S 2>/dev/null \
      | grep -qE '^-P (INPUT|FORWARD) (DROP|REJECT)$|^-A (INPUT|FORWARD) .* -j (DROP|REJECT)( |$)'; then
      pass "iptables con politica o regla de bloqueo"; return
    fi
  fi
  if [[ -n "$ufw_note" ]]; then
    fail "$ufw_note y sin bloqueo en nftables/iptables"
  else
    fail "sin firewall con politica de bloqueo (ufw/nftables/iptables)"
  fi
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
  local f name owner unexpected=() unowned=()
  while IFS= read -r f; do
    name=$(basename "$f")
    owner=$(stat -c %U "$f" 2>/dev/null)
    # Un SUID/SGID debe ser de root y estar en la linea base por nombre.
    if [[ "$owner" != "root" ]]; then
      unexpected+=("$f (dueno ${owner:-?})"); continue
    fi
    if [[ "$known" != *" $name "* ]]; then
      unexpected+=("$f"); continue
    fi
    # El nombre se puede imitar: exigir que un paquete instalado lo justifique.
    # En sistemas con /bin -> /usr/bin, dpkg registra la ruta corta: se prueban
    # las dos formas antes de darlo por huerfano.
    if have dpkg && ! dpkg -S "$f" >/dev/null 2>&1; then
      local alt=""
      case "$f" in
        /usr/bin/*) alt="/bin/${f#/usr/bin/}" ;;
        /usr/sbin/*) alt="/sbin/${f#/usr/sbin/}" ;;
        /usr/lib/*) alt="/lib/${f#/usr/lib/}" ;;
      esac
      if [[ -z "$alt" ]] || ! dpkg -S "$alt" >/dev/null 2>&1; then
        unowned+=("$f")
      fi
    fi
  done < <(timeout 60 find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null)
  if [[ ${#unexpected[@]} -eq 0 && ${#unowned[@]} -eq 0 ]]; then
    pass "SUID/SGID de root, en la linea base y respaldados por un paquete"
  else
    local msg=()
    if [[ ${#unexpected[@]} -gt 0 ]]; then
      msg+=("${#unexpected[@]} fuera de linea base: $(printf '%s ' "${unexpected[@]:0:3}")")
    fi
    if [[ ${#unowned[@]} -gt 0 ]]; then
      msg+=("${#unowned[@]} sin paquete que los justifique: $(printf '%s ' "${unowned[@]:0:3}")")
    fi
    warn "${msg[*]}"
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
  local den score=0
  printf '\nResumen: %d controles | PASS %d | FAIL %d | WARN %d | SKIP %d\n' \
    "$TOTAL" "$N_PASS" "$N_FAIL" "$N_WARN" "$N_SKIP"
  # Los WARN cuentan en el denominador: "revisar" no es cumplir.
  den=$((N_PASS + N_FAIL + N_WARN))
  if [[ "$den" -gt 0 ]]; then
    score=$((100 * N_PASS / den))
  fi
  printf 'Cumplimiento (PASS sobre PASS+FAIL+WARN): %d%%\n' "$score"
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

usage() {
  cat <<'EOF'
Uso: ./audit.sh [--explain]

  --explain   dos lineas por control: el riesgo que cubre y como se arregla
  --version   muestra la version
  -h, --help  muestra esta ayuda
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --explain) EXPLAIN=1 ;;
    --version) printf '%s\n' "$VERSION"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Opcion desconocida: %s\n\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

main "$@"
