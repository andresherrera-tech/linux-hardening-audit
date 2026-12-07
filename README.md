# Hardening y auditoría de un servidor Linux

Audita un Ubuntu 24.04 con un script de **solo lectura** (`audit.sh`, 38
controles) y corrige un subconjunto
**reversible** con backup y rollback (`hardening.sh`). El escenario se practica
sobre un **laboratorio descartable** con usuarios, archivos y un servicio HTTP
de juguete.

## Idea

Un servidor sin revisar no se sabe si está bien: se supone. Este proyecto
reemplaza la suposición por una foto medible. `audit.sh` lee el estado real del
sistema, lo compara con una política y reporta `PASS`, `FAIL`, `WARN` o `SKIP`
con severidad. `hardening.sh` corrige solo lo que es seguro y reversible, y
siempre deja un backup.

Un control que no se pudo evaluar se reporta como `SKIP`, nunca como `PASS`.
El cumplimiento se calcula sobre `PASS + FAIL + WARN`: los `SKIP` no inflan el
número y un `WARN` no cuenta como cumplido. Con `--explain`, cada control suma
dos líneas: el riesgo que cubre y cómo se arregla.

## Laboratorio descartable

El escenario usa usuarios y servicios de juguete, no una máquina real. `lab/`
crea y retira ese escenario:

| Elemento | Para qué |
|---|---|
| `toy-ana` | Cuenta común, sin sudo, home `755` (falla deliberada). |
| `toy-svc` | Cuenta de servicio sin login. |
| `0.0.0.0:8080` | HTTP de juguete expuesto a propósito. |
| `/etc/toy-lab/open.conf` | Archivo `666` para disparar `FS-04`. |
| `/srv/toy-app/secret.txt` | Archivo `666` para practicar permisos. |
| `127.0.0.1:2222` | SSH local, nunca expuesto a la red. |

Corre en una distro WSL2 descartable; cuando termina, se retira con
`wsl --unregister Ubuntu-24.04`.

```bash
sudo bash lab/setup-lab.sh        # crea usuarios, archivos y servicio
sudo bash lab/hardening-lab.sh    # SSH, ufw, auditd y permisos
sudo bash lab/inventory.sh        # ss, id, systemctl, journalctl
sudo bash lab/teardown-lab.sh     # retira todo
sudo bash lab/teardown-lab.sh --revert  # deshace el hardening
```

## Resultado real

Medido en Ubuntu 24.04.5 sobre WSL2 (kernel `6.18.58.1-microsoft-standard-WSL2`),
con el laboratorio completo. Las salidas crudas están en
[antes.txt](docs/samples/antes.txt) y [despues.txt](docs/samples/despues.txt);
el detalle, en [docs/evidence.md](docs/evidence.md).

```text
antes    38 controles | PASS 22 | FAIL 13 | WARN 3 | SKIP 0 | 57%
después  38 controles | PASS 33 | FAIL  5 | WARN 0 | SKIP 0 | 86%
```

El porcentaje se trunca: `22/38 = 57,8%` se muestra `57%` y `33/38 = 86,8%` se
muestra `86%`. No se redondea hacia arriba para no inflar el cumplimiento.

Once controles pasaron a `PASS`:

| Control | Antes | Después | Cambio |
|---|---|---|---|
| `ACC-03` | WARN | PASS | `PermitRootLogin no` |
| `ACC-04` | FAIL | PASS | `PasswordAuthentication no` |
| `ACC-06` | FAIL | PASS | `MaxAuthTries 3` |
| `ACC-09` | FAIL | PASS | `UMASK=027 PASS_MAX_DAYS=90 INACTIVE=30` |
| `NET-01` | FAIL | PASS | `ufw` activo |
| `NET-02` | WARN | PASS | sin puertos en `0.0.0.0` |
| `NET-04` | FAIL | PASS | `accept_redirects all=0 default=0` |
| `NET-05` | FAIL | PASS | `accept_source_route all=0 default=0` |
| `FS-04` | FAIL | PASS | sin archivos world-writable en `/etc` |
| `FS-05` | WARN | PASS | homes sin permisos para otros |
| `KRN-02` | FAIL | PASS | `dmesg_restrict=1` |

Evidencia cruda: [antes.txt](docs/samples/antes.txt),
[despues.txt](docs/samples/despues.txt) y
[explain.txt](docs/samples/explain.txt), con la salida de `--explain`. Los
inventarios del sistema están en
[inventario-antes.txt](docs/samples/inventario-antes.txt) y
[inventario-despues.txt](docs/samples/inventario-despues.txt).

## Los 38 controles

| Grupo | Qué cubre | Controles |
|---|---|---|
| `SYS` | Versión, parches, actualizaciones automáticas, NTP, AppArmor | 5 |
| `ACC` | UID 0, cuentas sin contraseña, SSH, PAM, `login.defs`, sudo | 10 |
| `NET` | Firewall, puertos, forwarding, redirects, `rp_filter`, servicios inseguros | 8 |
| `FS` | Permisos de `/etc/shadow`, `passwd`, `/tmp`, homes, SUID/SGID | 6 |
| `KRN` | ASLR, `dmesg`, punteros del kernel, `ptrace`, core dumps | 5 |
| `LOG` | journald, auditd, rsyslog, logrotate | 4 |

Catálogo completo, con valor esperado y estado:
[docs/hardening-checklist.md](docs/hardening-checklist.md). Las decisiones de
diseño y sus contras, en [docs/tradeoffs.md](docs/tradeoffs.md).

## Uso

```bash
# auditoría (solo lectura. Con sudo evalúa ACC-02 y NET-01)
sudo ./audit.sh

# con el riesgo y el arreglo de cada control
sudo ./audit.sh --explain

# guardar evidencia en un temporal
sudo ./audit.sh | tee /tmp/despues.txt
sudo ./audit.sh --explain | tee /tmp/explain.txt

# hardening: por defecto solo muestra el plan
sudo ./hardening.sh
sudo ./hardening.sh --apply
sudo ./hardening.sh --rollback
```

`hardening.sh` solo toca `/etc/sysctl.d/99-hardening.conf` y
`/etc/login.defs`. No edita PAM, no instala paquetes y no enciende firewall:
eso queda en `lab/hardening-lab.sh` o como paso manual, para no arriesgar un
bloqueo de `sudo`.

Dos salvaguardas más: `--rollback` repone también los valores de `sysctl` que el
script cambió, guardados en `SYSCTL_RUNTIME` dentro del backup; y
`lab/hardening-lab.sh` no enciende `ufw` si SSH escucha fuera de loopback, para
no cortar el acceso remoto.

Las capturas publicadas se redactaron antes de commitear: el hostname real se
reemplazó por `lab-host` y no aparece ningún nombre de usuario personal. Por eso
los ejemplos escriben en `/tmp` y no directo en `docs/samples/`.

## Qué queda pendiente (y por qué)

| ID | Severidad | Pendiente | Motivo |
|---|---|---|---|
| `SYS-02` | ALTA | 35 paquetes actualizables | Requiere `apt upgrade`. Se documenta, no se automatiza |
| `SYS-05` | MEDIA | AppArmor deshabilitado | Límite de WSL2: el kernel no expone el LSM |
| `ACC-07` | MEDIA | `pam_faillock` | Edición de PAM. Riesgo de bloquear el acceso |
| `ACC-08` | MEDIA | `pam_pwquality` | Requiere paquete y edición de PAM |
| `LOG-02` | ALTA | `auditd` inactivo | El kernel de WSL niega el netlink de auditoría |

Son fallos del entorno o decisiones deliberadas, no del script. `SYS-05` y
`LOG-02` son límites de WSL2 (`LOG-02` sí se instaló: queda `FAIL` porque el
servicio no arranca). `SYS-02`, `ACC-07` y `ACC-08` se dejan manuales a
propósito para no cambiar el sistema fuera de una ventana controlada.

## Decisión de diseño: backups fuera de `/mnt/c`

`/mnt/c` es DrvFs y no preserva permisos POSIX. Un rollback hecho desde ahí dejó
`/etc/login.defs` en `777` y disparó `FS-04`. Por eso los backups van a
`/var/backups/linux-hardening-audit`, en el filesystem Linux, y `apply_kv()`
conserva modo y dueño del archivo original.

## Estructura

```text
linux-hardening-audit/
├── README.md
├── audit.sh
├── hardening.sh
├── docs/
│   ├── hardening-checklist.md
│   ├── evidence.md
│   ├── tradeoffs.md
│   └── samples/
│       ├── antes.txt
│       ├── despues.txt
│       ├── explain.txt
│       ├── inventario-antes.txt
│       └── inventario-despues.txt
├── lab/
│   ├── README.md
│   ├── setup-lab.sh
│   ├── hardening-lab.sh
│   ├── teardown-lab.sh
│   └── inventory.sh
└── tests/
    └── smoke.sh
```

## Cómo se valida

```bash
bash tests/smoke.sh
```

Corre `bash -n`, `shellcheck`, ejecuta la auditoría y verifica que imprima los
38 controles y las 38 explicaciones de `--explain`. El dry-run de
`hardening.sh` no cambia nada.


