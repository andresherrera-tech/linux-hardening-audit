# Laboratorio — reproducir el proyecto

Guía para repetir la auditoría y el hardening en un Ubuntu dentro de WSL2, con
usuarios y servicios de juguete. No hace falta una máquina aparte ni servicios
en la nube.

## Requisitos

- Windows 10/11 con WSL2 habilitado.
- Ubuntu 24.04 (o compatible).
- `sudo` en la cuenta de Linux.
- `openssh-server`, `ufw` y `python3` los instala `setup-lab.sh`.

## 1. Instalar Ubuntu en WSL2

En PowerShell (como administrador):

```powershell
wsl --install -d Ubuntu-24.04
```

Reiniciar si lo pide, y al abrir Ubuntu crear la cuenta y la contraseña.

Verificar:

```bash
lsb_release -ds      # Ubuntu 24.04.x LTS
uname -r             # ...-microsoft-standard-WSL2
wsl.exe --version    # WSL 2.x
```

## 2. Activar systemd

`hardening.sh` y los controles de `auditd`/`rsyslog` esperan `systemctl`. Si no
está activo, crear `/etc/wsl.conf`:

```bash
sudo tee /etc/wsl.conf >/dev/null <<'EOF'
[boot]
systemd=true
EOF
```

Después, desde PowerShell:

```powershell
wsl --shutdown
```

Y volver a entrar a Ubuntu. Comprobar:

```bash
systemctl is-system-running   # running o degraded
```

## 3. Herramientas de validación

```bash
sudo apt update
sudo apt install -y shellcheck jq
shellcheck --version
jq --version
```

## 4. Copiar el proyecto

Si está en el disco de Windows, se accede desde `/mnt/c`. Ejemplo:

```bash
cd "/mnt/c/Users/<usuario>/Documents/Proyecto predeterminado/Portafolio/proyectos/linux-hardening-audit"
```

> Importante: los `.sh` deben tener finales de línea **LF**. Si vinieron de
> Windows con CRLF, corregir con `sed -i 's/\r$//' audit.sh hardening.sh lab/*.sh`.

Dar permiso de ejecución:

```bash
chmod +x audit.sh hardening.sh lab/*.sh
bash -n audit.sh hardening.sh lab/*.sh
shellcheck -S warning audit.sh hardening.sh lab/*.sh
```

## 5. Montar el laboratorio

```bash
sudo bash lab/setup-lab.sh
```

Crea:

- `toy-ana`: cuenta común sin sudo, home `755` (falla deliberada).
- `toy-svc`: cuenta de servicio con `/usr/sbin/nologin`.
- `/etc/toy-lab/open.conf` y `/srv/toy-app/secret.txt` en modo `666`.
- HTTP de juguete en `0.0.0.0:8080`.
- SSH en `127.0.0.1:2222` mediante un override de `ssh.socket`.

Comprobar los puertos:

```bash
ss -tlnp | grep -E ':22|:2222|:8080'
```

Debe aparecer `127.0.0.1:2222` y `0.0.0.0:8080`, **nunca** `0.0.0.0:22`.

## 6. Foto "antes"

```bash
sudo bash audit.sh | tee /tmp/antes.txt
sudo bash audit.sh --explain | tee /tmp/explain.txt
sudo bash lab/inventory.sh > /tmp/inventario-antes.txt
```

Se escribe en `/tmp` y no en `docs/samples/`: la salida trae el hostname y el
usuario reales. Antes de publicar, redactar:

```bash
sed -i 's/<hostname-real>/lab-host/g' /tmp/antes.txt /tmp/explain.txt \
  /tmp/inventario-antes.txt
```

Anotar el resumen (`PASS`, `FAIL`, `WARN`, `SKIP`, cumplimiento). En este
laboratorio: `PASS 22 | FAIL 13 | WARN 3 | SKIP 0 | 57%`.

## 7. Remediación

Primero el plan, que no cambia nada:

```bash
sudo bash hardening.sh
```

Si el plan es el esperado, aplicar lo reversible:

```bash
sudo bash hardening.sh --apply
```

El script respalda `/etc/sysctl.d/99-hardening.conf` y `/etc/login.defs` en
`/var/backups/linux-hardening-audit/<fecha-hora>/`.

Después, el hardening del laboratorio (SSH, firewall, permisos y apagado del
servicio de juguete):

```bash
sudo bash lab/hardening-lab.sh
```

Deja su propio backup en
`/var/backups/linux-hardening-audit/lab-<fecha-hora>/`. Si SSH escuchara fuera
de loopback, no activa `ufw` y avisa: activar `deny incoming` sin permitir SSH
corta el acceso remoto.

## 8. Foto "después"

```bash
sudo bash audit.sh | tee /tmp/despues.txt
sudo bash lab/inventory.sh > /tmp/inventario-despues.txt
```

Mismo cuidado: redactar el hostname antes de copiar a `docs/samples/`.
Comparar con `antes.txt`. En este laboratorio: `57%` → `86%`, con once
controles corregidos y el puerto `8080` cerrado.

## 9. Probar el rollback

```bash
sudo bash hardening.sh --rollback
sudo bash audit.sh
```

Después se puede volver a aplicar con `--apply`.

Para deshacer también el hardening del laboratorio:

```bash
sudo bash lab/teardown-lab.sh --revert
```

Y para retirar usuarios, archivos y servicio de juguete:

```bash
sudo bash lab/teardown-lab.sh
```

## Límites del laboratorio

- **AppArmor**: WSL2 no expone el LSM, así que `SYS-05` queda en `FAIL`. Es un
  límite del entorno, no algo que el script pueda arreglar.
- **auditd**: se instala, pero el kernel de WSL niega el netlink de auditoría.
  `LOG-02` queda `FAIL` con el motivo; en una VM real arranca.
- **SSH**: el laboratorio lo limita a `127.0.0.1:2222`. No reproduce acceso
  remoto real, pero permite evaluar la configuración sin exponer la máquina.
- **sysctl**: los parámetros de red se aplican en runtime y persisten vía
  `/etc/sysctl.d/99-hardening.conf`; se verifican después de `sysctl --system`.
- **Paquetes**: el upgrade de los paquetes queda pendiente a propósito.

## Validación rápida

```bash
bash tests/smoke.sh
```

Comprueba sintaxis, `shellcheck`, los 38 controles y que el dry-run no cree
backups. No requiere root.
