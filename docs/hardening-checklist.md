# Catálogo de controles — `audit.sh` 1.6.0

38 controles en seis grupos. Cada fila indica qué se evalúa, el valor esperado
y el resultado real en este laboratorio (Ubuntu 24.04.5 / WSL2, con el
laboratorio descartable montado).

Estados: `PASS` cumple · `FAIL` no cumple · `WARN` revisar · `SKIP` no
evaluado (nunca cuenta como `PASS`).

---

## SYS — Sistema (5)

| ID | Sev | Qué evalúa | Esperado | Antes | Después |
|---|---|---|---|---|---|
| SYS-01 | MEDIA | Versión de Ubuntu y kernel | Ubuntu LTS soportada | PASS | PASS |
| SYS-02 | ALTA | Paquetes actualizables (`apt-get -s upgrade`) | 0 pendientes | FAIL (35) | FAIL (35) |
| SYS-03 | MEDIA | `unattended-upgrades` instalado y habilitado | activo | PASS | PASS |
| SYS-04 | BAJA | Reloj sincronizado por NTP | sincronizado | PASS | PASS |
| SYS-05 | MEDIA | AppArmor habilitado | `enabled` | FAIL | FAIL |

## ACC — Accesos y autenticación (10)

| ID | Sev | Qué evalúa | Esperado | Antes | Después |
|---|---|---|---|---|---|
| ACC-01 | ALTA | Cuentas con UID 0 | solo `root` | PASS | PASS |
| ACC-02 | ALTA | Cuentas con contraseña vacía (`/etc/shadow`) | ninguna | PASS | PASS |
| ACC-03 | ALTA | SSH `PermitRootLogin` | `no` | WARN | **PASS** |
| ACC-04 | ALTA | SSH `PasswordAuthentication` | `no` | FAIL | **PASS** |
| ACC-05 | ALTA | SSH `PermitEmptyPasswords` | `no` | PASS | PASS |
| ACC-06 | MEDIA | SSH `MaxAuthTries` | ≤ 4 | FAIL | **PASS** |
| ACC-07 | MEDIA | Bloqueo por intentos fallidos | `pam_faillock`/`pam_tally2` | FAIL | FAIL |
| ACC-08 | MEDIA | Calidad de contraseñas | `pam_pwquality`, `minlen` ≥ 12 | FAIL | FAIL |
| ACC-09 | MEDIA | `login.defs` | `UMASK` 027/077, `PASS_MAX_DAYS` ≤ 365, `PASS_MIN_DAYS` ≥ 1, `INACTIVE` ≤ 30 | FAIL | **PASS** |
| ACC-10 | MEDIA | Grupo `sudo` | ≤ 3 integrantes, sin `NOPASSWD` | PASS | PASS |

> En la ronda 1, `ACC-03` a `ACC-06` daban `SKIP` porque `openssh-server` no
> estaba instalado. En la ronda final se instaló un SSH solo en
> `127.0.0.1:2222`, así que se evaluaron de verdad.

## NET — Red (8)

| ID | Sev | Qué evalúa | Esperado | Antes | Después |
|---|---|---|---|---|---|
| NET-01 | ALTA | Firewall activo con política de bloqueo (`ufw`/`nftables`/`iptables`) | activo y `deny`/`drop` | FAIL | **PASS** |
| NET-02 | MEDIA | Puertos TCP/UDP escuchando en todas las interfaces | ninguno | WARN (`0.0.0.0:8080`) | **PASS** |
| NET-03 | MEDIA | `net.ipv4.ip_forward` | `0` | PASS | PASS |
| NET-04 | MEDIA | `accept_redirects` (`all` y `default`) | `0` | FAIL | **PASS** |
| NET-05 | MEDIA | `accept_source_route` (`all` y `default`) | `0` | FAIL | **PASS** |
| NET-06 | BAJA | `rp_filter` (`all` y `default`) | `1` o `2` | PASS | PASS |
| NET-07 | BAJA | `net.ipv4.tcp_syncookies` | `1` | PASS | PASS |
| NET-08 | ALTA | Servicios inseguros (`telnet`/`rsh`/`tftp`/`ftp`) | ninguno | PASS | PASS |

## FS — Sistema de archivos (6)

| ID | Sev | Qué evalúa | Esperado | Antes | Después |
|---|---|---|---|---|---|
| FS-01 | ALTA | Permisos de `/etc/shadow` | `640 root:shadow` o más restrictivo | PASS | PASS |
| FS-02 | MEDIA | Permisos de `passwd`, `group` y `gshadow` | `644`/`644`/`640` | PASS | PASS |
| FS-03 | MEDIA | Sticky bit en `/tmp` | `1777` | PASS | PASS |
| FS-04 | MEDIA | Archivos world-writable en `/etc` | ninguno | FAIL (`/etc/toy-lab/open.conf`) | **PASS** |
| FS-05 | MEDIA | Homes accesibles por otros usuarios | ninguno | WARN (`toy-ana=755`) | **PASS** |
| FS-06 | BAJA | SUID/SGID fuera de la línea base, de otro dueño o sin paquete que los justifique | ninguno | PASS | PASS |

## KRN — Kernel (5)

| ID | Sev | Qué evalúa | Esperado | Antes | Después |
|---|---|---|---|---|---|
| KRN-01 | ALTA | ASLR (`randomize_va_space`) | `2` | PASS | PASS |
| KRN-02 | MEDIA | `kernel.dmesg_restrict` | `1` | FAIL | **PASS** |
| KRN-03 | MEDIA | `kernel.kptr_restrict` | `1` o `2` | PASS | PASS |
| KRN-04 | MEDIA | `kernel.yama.ptrace_scope` | ≥ `1` | PASS | PASS |
| KRN-05 | MEDIA | `fs.suid_dumpable` | `0` | PASS | PASS |

## LOG — Auditoría y registros (4)

| ID | Sev | Qué evalúa | Esperado | Antes | Después |
|---|---|---|---|---|---|
| LOG-01 | MEDIA | journald persistente | `Storage=persistent` o `/var/log/journal` | PASS | PASS |
| LOG-02 | ALTA | `auditd` instalado y activo | activo | FAIL | FAIL |
| LOG-03 | MEDIA | `rsyslog` instalado y activo | activo | PASS | PASS |
| LOG-04 | BAJA | `logrotate` configurado | `/etc/logrotate.conf` | PASS | PASS |

> `LOG-02` pasa de "no instalado" a "instalado pero inactivo": el kernel de
> WSL niega el netlink de auditoría. Sigue siendo `FAIL`, pero por un límite
> del entorno y no por falta del paquete.

---

## Resumen

```text
antes    38 controles | PASS 22 | FAIL 13 | WARN 3 | SKIP 0 | 57%
después  38 controles | PASS 33 | FAIL  5 | WARN 0 | SKIP 0 | 86%
```

El cumplimiento se calcula sobre `PASS + FAIL + WARN`. Los `SKIP` no cuentan.
El porcentaje se trunca: `22/38 = 57,8%` se muestra `57%` y `33/38 = 86,8%` se
muestra `86%`; nunca se redondea hacia arriba.

Con `--explain`, el script agrega dos líneas por control: el riesgo que cubre y
el comando o cambio que lo corrige. La salida completa está en
`docs/samples/explain.txt`.

## Qué corrige cada script

- `hardening.sh` → `ACC-09` (`/etc/login.defs`) y `NET-04`, `NET-05`,
  `KRN-02` (`/etc/sysctl.d/99-hardening.conf`).
- `lab/hardening-lab.sh` → `ACC-03`, `ACC-04`, `ACC-06`, `NET-01`, `NET-02`,
  `FS-04` y `FS-05`: SSH, ufw, permisos y apagado del servicio de juguete.

El resto queda como paso manual documentado en `README.md`.
