# Tradeoffs y decisiones — Proyecto 04

Este documento registra las decisiones que tienen un costo. No es una lista de
aciertos: cada elección deja algo afuera, y eso se explica.

## 1. `audit.sh` de solo lectura, `hardening.sh` aparte

**Decisión:** separar mirar de corregir en dos scripts.

**A favor:** la auditoría se puede correr en un servidor en producción sin
ventana de mantenimiento y sin riesgo de cambiar estado. El código que escribe
es chico y auditable.

**En contra:** hay dos programas que mantener y una persona tiene que decidir
cuándo pasar de uno al otro. Un script único con `--fix` sería más corto, pero
mezclaría lectura y escritura en el mismo binario que corre como root.

## 2. Dry-run por defecto y `--apply` explícito

**Decisión:** `hardening.sh` sin flags no escribe nada.

**A favor:** el plan se revisa antes de tocar el sistema. Un error de tipeo no
cambia configuración por accidente.

**En contra:** requiere dos pasos y alguien puede quedarse en el plan creyendo
que aplicó. Se mitiga imprimiendo el modo (`dryrun`) en la cabecera y el
comando exacto para aplicar.

## 3. Backups en `/var/backups`, no en el repo

**Decisión:** guardar los backups en el filesystem Linux.

**A favor:** se preservan modo y dueño. El rollback deja los archivos como
estaban.

**En contra:** el backup no viaja con el repositorio y hay que documentar dónde
está. La alternativa —`/mnt/c`— ya demostró que rompe permisos: un rollback
dejó `/etc/login.defs` en `777` y disparó `FS-04`.

## 4. `SKIP` no cuenta como `PASS`

**Decisión:** el porcentaje se calcula sobre `PASS + FAIL`.

**A favor:** el número no se infla cuando falta una herramienta o un permiso.
Obliga a distinguir "no cumple" de "no se pudo medir".

**En contra:** dos laboratorios con distinta cobertura pueden mostrar el mismo
porcentaje. Por eso el resumen muestra siempre los cuatro contadores y no solo
el porcentaje.

## 5. SSH solo en loopback

**Decisión:** instalar `openssh-server` escuchando en `127.0.0.1:2222`, con un
override de `ssh.socket`.

**A favor:** permite evaluar `ACC-03` a `ACC-06` de verdad, sin abrir un
servicio a la red ni exponer la máquina.

**En contra:** no reproduce un servidor SSH real con acceso remoto. El
laboratorio prueba la configuración, no el camino de red completo. Se acepta
porque la regla del proyecto es no exponer servicios locales.

## 6. `auditd` se instala aunque no arranque en WSL

**Decisión:** dejarlo instalado y reportar `LOG-02` como `FAIL` con el motivo.

**A favor:** el control queda probado y la evidencia muestra el comportamiento
real del entorno. En una VM el mismo script debería dar `PASS`.

**En contra:** un `FAIL` que no se puede corregir en este equipo. Se documenta
como límite, no se marca `SKIP`, porque el paquete está y el servicio intenta
arrancar: el problema es del kernel, no de la evaluación.

## 7. PAM y `apt upgrade` manuales

**Decisión:** no automatizar `pam_faillock`, `pam_pwquality` ni el upgrade.

**A favor:** evita dejar sin `sudo` a la única cuenta administrativa o romper
el entorno en medio de la captura de evidencia.

**En contra:** quedan dos `FAIL` de severidad media (`ACC-07`, `ACC-08`) y uno
alto (`SYS-02`). El proyecto es menos "completo" en número, pero más honesto
sobre el riesgo de automatizar PAM sin consola de rescate.

## 8. `all` y `default` en sysctl

**Decisión:** exigir los dos valores en los controles de red.

**A favor:** evita falsos `PASS`. `all` cubre interfaces existentes; `default`
cubre las que se creen después. Mirar solo uno deja pasar el otro.

**En contra:** un control más estricto puede marcar `FAIL` en equipos donde
solo importa la interfaz actual. Se prefiere el falso `FAIL` al falso `PASS`.

## 9. Línea base de SUID con triaje

**Decisión:** comparar contra una lista conocida y revisar solo lo nuevo.

**A favor:** menos ruido que marcar todos los SUID como peligrosos.

**En contra:** la lista puede quedar vieja y aceptar un binario que ya no
debería estar. En producción habría que versionarla y revisarla con cada
actualización del sistema.

## 10. Laboratorio descartable, no la máquina principal

**Decisión:** crear usuarios, archivos `666`, un HTTP en `0.0.0.0:8080` y un
SSH local; retirarlos con `teardown-lab.sh`.

**A favor:** las fallas son reproducibles y no se ensucia el equipo real. Los
logs publicados no salen de la máquina principal.

**En contra:** el laboratorio hay que montarlo antes de cada captura y el
`teardown` tiene que ser confiable. Por eso los scripts son idempotentes y
tienen `--revert` para deshacer el hardening.

## Qué cambiaría en producción

- Línea base aprobada por el equipo, no una política genérica.
- Scripts versionados en Git con revisión obligatoria antes de `--apply`.
- Auditoría programada (cron o CI) y comparación contra el último informe para
  detectar deriva.
- Hardening separado por rol: no es lo mismo un servidor web que un salto SSH.
- PAM probado en una consola de rescate antes de aplicarlo.
- Backups y evidencia en almacenamiento central, con retención definida.
