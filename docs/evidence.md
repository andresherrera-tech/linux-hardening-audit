# Evidencia — antes y después

Registro de la auditoría y la remediación ejecutadas en el laboratorio. Las
salidas crudas están en `docs/samples/antes.txt`, `docs/samples/despues.txt` y
`docs/samples/explain.txt`; los inventarios, en `inventario-antes.txt` /
`inventario-despues.txt`.

## Entorno

| Dato | Valor |
|---|---|
| Sistema | Ubuntu 24.04.5 LTS |
| Kernel | `6.18.58.1-microsoft-standard-WSL2` |
| Host | `lab-host` (redactado) |
| Virtualización | WSL2 sobre Windows, con systemd |
| Usuario | `root` (la auditoría se ejecuta con `sudo`) |
| `audit.sh` | 1.6.0 · 38 controles |
| `hardening.sh` | 0.1.3 |
| Herramientas | `shellcheck 0.9.0`, `jq 1.7`, `bash 5.2.21` |

## Cómo se capturó

```bash
# 1. montar el laboratorio descartable
sudo bash lab/setup-lab.sh

# 2. foto inicial, como root, en un temporal
sudo bash audit.sh | tee /tmp/antes.txt
sudo bash audit.sh --explain | tee /tmp/explain.txt
sudo bash lab/inventory.sh > /tmp/inventario-antes.txt

# 3. remediación: plan, aplicación y hardening manual del lab
sudo bash hardening.sh
sudo bash hardening.sh --apply
sudo bash lab/hardening-lab.sh

# 4. foto final
sudo bash audit.sh | tee /tmp/despues.txt
sudo bash lab/inventory.sh > /tmp/inventario-despues.txt

# 5. redactar antes de publicar: hostname real -> lab-host
sed -i 's/<hostname-real>/lab-host/g' /tmp/antes.txt /tmp/despues.txt \
  /tmp/explain.txt /tmp/inventario-*.txt
```

`hardening.sh --apply` deja un backup en
`/var/backups/linux-hardening-audit/<fecha-hora>/` con `MANIFEST`, `ABSENT` y
`SYSCTL_RUNTIME` (valores previos de `sysctl`, para reponerlos en el rollback).
`lab/hardening-lab.sh` deja el suyo en
`/var/backups/linux-hardening-audit/lab-<fecha-hora>/`. Rollback con
`sudo ./hardening.sh --rollback`.

## Resumen

```text
antes    38 controles | PASS 22 | FAIL 13 | WARN 3 | SKIP 0 | 57%
después  38 controles | PASS 33 | FAIL  5 | WARN 0 | SKIP 0 | 86%
```

El porcentaje se trunca: `22/38 = 57,8%` se muestra `57%` y `33/38 = 86,8%` se
muestra `86%`. Nunca se redondea hacia arriba: el número publicado no puede ser
mayor que el real.

## Controles que cambiaron (11)

| ID | Sev | Antes | Después | Detalle después |
|---|---|---|---|---|
| `ACC-03` | ALTA | WARN | PASS | `PermitRootLogin no` |
| `ACC-04` | ALTA | FAIL | PASS | `PasswordAuthentication no` |
| `ACC-06` | MEDIA | FAIL | PASS | `MaxAuthTries 3` |
| `ACC-09` | MEDIA | FAIL | PASS | `UMASK=027 PASS_MAX_DAYS=90 INACTIVE=30` |
| `NET-01` | ALTA | FAIL | PASS | `ufw` activo con default incoming deny |
| `NET-02` | MEDIA | WARN | PASS | sin puertos en `0.0.0.0` |
| `NET-04` | MEDIA | FAIL | PASS | `accept_redirects all=0 default=0` |
| `NET-05` | MEDIA | FAIL | PASS | `accept_source_route all=0 default=0` |
| `FS-04` | MEDIA | FAIL | PASS | sin world-writable en `/etc` |
| `FS-05` | MEDIA | WARN | PASS | homes sin permisos para otros |
| `KRN-02` | MEDIA | FAIL | PASS | `dmesg_restrict=1` |

## Fallos que quedan (5)

| ID | Sev | Detalle | Motivo de no automatizar |
|---|---|---|---|
| `SYS-02` | ALTA | 35 paquetes actualizables | `apt upgrade` cambia cientos de paquetes; se hace en ventana |
| `SYS-05` | MEDIA | AppArmor presente pero deshabilitado | WSL2 no expone el LSM; límite del lab |
| `ACC-07` | MEDIA | Sin bloqueo por intentos fallidos | Editar PAM puede bloquear el acceso |
| `ACC-08` | MEDIA | Sin política de calidad de contraseñas | Requiere paquete y edición de PAM |
| `LOG-02` | ALTA | `auditd` instalado pero inactivo | El kernel de WSL niega el netlink (`Operation not permitted`) |

## Lectura de los números

- **PASS 33**: controles que cumplen la política.
- **FAIL 5**: diferencia real entre el estado y lo esperado.
- **WARN 0**: no queda ninguna revisión manual pendiente de clasificar.
- **SKIP 0**: el laboratorio permitió evaluar los 38, incluidos los cuatro de SSH.
- **86%**: `100 × 33 / (33 + 5 + 0)`, truncado.

## Límites del laboratorio

- **AppArmor**: no se puede habilitar en WSL2. Se documenta como límite, no
  como algo corregido.
- **auditd**: se instala y se habilita, pero el kernel de WSL rechaza el
  netlink de auditoría. En una VM real arranca; acá queda `FAIL` y explicado.
- **SSH**: se instaló solo en `127.0.0.1:2222` con un override de `ssh.socket`.
  Así se evaluaron `ACC-03` a `ACC-06` sin exponer un servicio a la red.
- **Paquetes**: el upgrade queda pendiente a propósito para no alterar el
  entorno durante la captura de evidencia.
- **PAM**: `faillock` y `pwquality` se dejan como paso manual porque una regla
  mal puesta puede dejar sin `sudo` a la única cuenta administrativa.
