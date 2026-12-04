# ShellForSell — Writeup (HTB Sherlock, Easy) — versión censurada

> Las respuestas del laboratorio están tapadas con cuadros negros etiquetados `T#` (número de tarea de HTB). El resto de la evidencia se conserva.

**Autor:** Kevin Apablaza

**Fecha:** 12 de diciembre de 2026

**Escenario:** servidor interno `admsrv01` de Alliance Systems presuntamente comprometido. Se entrega un triage de UAC (`uac-admsrv01.tar.gz`).
**Hora de referencia:** todas las horas están en **UTC** (+0000), tal como aparecen en los logs.

## Introducción

**ShellForSell** es un Sherlock de Hack The Box (dificultad Easy) que simula la respuesta a un incidente en un servidor Linux interno de Alliance Systems, presuntamente comprometido. Como evidencia se entrega un triage de la herramienta UAC (Unix-like Artifacts Collector), por lo que el análisis es completamente forense: no hay un sistema en vivo que consultar.

Este laboratorio tiene como objetivo aprender a:

- Trabajar con un triage forense de UAC: su estructura, los logs recolectados, la línea de tiempo (`bodyfile`) y los archivos de `live_response`.
- Analizar logs web de Apache y Nginx para identificar al atacante, su enumeración y un ataque de credenciales.
- Reconocer una cadena de explotación contra WordPress y su rastro en el `debug.log`.
- Seguir la actividad posterior al acceso: web shell, usuarios creados, acceso por SSH, persistencia y robo de datos.
- Reconstruir una línea de tiempo a partir de fechas y valores epoch, y documentar cada hallazgo con evidencia.

**Herramientas:** Kali Linux, `grep`, `awk`, `zcat`, `sort`, `uniq`, `xxd` y `date`.

## Preparación

```bash
mkdir ~/shellforsell && cd ~/shellforsell
unzip ShellForSell.zip                       # contraseña entregada por HTB
cd ShellForSell
sha256sum uac-admsrv01.tar.gz
# f452013d400416356ee8e0f15b052abf44c3deefe1a6f62ae3fc5976631ef5d7
mkdir uac && tar -xzf uac-admsrv01.tar.gz -C uac
```

Estructura del triage: `[root]/` (sistema de archivos), `live_response/`, `bodyfile/bodyfile.txt` (línea de tiempo), `hash_executables/`, `system/`, `uac.log`.

Logs web relevantes: `[root]/var/log/apache2/access.log.1` y `access.log.2.gz` (tráfico del incidente). `nginx/wordpress_access.log.1` es de junio y corresponde a la instalación legítima del sitio.

```bash
cd '[root]/var/log'
(zcat apache2/access.log.2.gz; cat apache2/access.log.1) > /tmp/apache_all.log
```

> Nota: el orden importa. `.2.gz` es más antiguo que `.1`.

## Línea de tiempo resumida (31/Jul/2026, UTC)

| Hora | Evento |
|---|---|
| [T1] | WPScan desde 192.168.72.131 inicia la enumeración |
| 09:10:04 a 09:10:06 | [T2] intentos de login en `wp-login.php` (todos fallidos) |
| [T4] | Inicio de la explotación: primeras peticiones `batch/v1` (confusión de rutas) |
| 09:16:04 | Inyección SQL completa y creación del administrador |
| 09:16:05 | Subida de plugin malicioso |
| [T6] | Primer comando OS (`id`) |
| [T8] | Login SSH como root con contraseña reutilizada |
| [T12] a 09:28:40 | Volcado de bases de datos a `/root/config.sql` (creación y última escritura) |
| 09:32:07 | Se modifica `[T9]` (persistencia) |

---

## Reconocimiento inicial

Identificación de los logs relevantes y de la IP atacante.

![Búsqueda de logs clave e historiales dentro del triage UAC](screenshots/00_1.png)
*Búsqueda de logs clave e historiales dentro del triage UAC*

![Directorios apache2 y nginx: los access.log vigentes están vacíos por rotación](screenshots/00_2.png)
*Directorios apache2 y nginx: los access.log vigentes están vacíos por rotación*

![Conteo de líneas: el tráfico está en access.log.1 y access.log.2.gz](screenshots/00_3.png)
*Conteo de líneas: el tráfico está en access.log.1 y access.log.2.gz*

![IPs en wordpress_access.log.1: solo 192.168.72.1 y .164](screenshots/00_4.png)
*IPs en wordpress_access.log.1: solo 192.168.72.1 y .164*

![Inicio de wordpress_access.log.1 (junio): instalación legítima del sitio](screenshots/00_5.png)
*Inicio de wordpress_access.log.1 (junio): instalación legítima del sitio*

![Búsqueda de archivos de configuración de WordPress en el triage](screenshots/00_6.png)
*Búsqueda de archivos de configuración de WordPress en el triage*

![Primera y última petición de las IPs candidatas](screenshots/00_7.png)
*Primera y última petición de las IPs candidatas*

![Rutas más solicitadas por IP](screenshots/00_8.png)
*Rutas más solicitadas por IP*

![192.168.72.131 sondea decenas de variantes de archivos de configuración](screenshots/00_9.png)
*192.168.72.131 sondea decenas de variantes de archivos de configuración*

![Peticiones a wp-login y xmlrpc por IP](screenshots/00_10.png)
*Peticiones a wp-login y xmlrpc por IP*

![Ubicación del sitio WordPress en el triage](screenshots/00_11.png)
*Ubicación del sitio WordPress en el triage*

![Del directorio WordPress solo se recolectó wp-content](screenshots/00_12.png)
*Del directorio WordPress solo se recolectó wp-content*

## Tarea 1 — Inicio de la enumeración

**Respuesta:** `[T1]`

Primera petición de la IP atacante, con user-agent `WPScan v3.8.28`:

```bash
grep "^192.168.72.131 " /tmp/apache_all.log | head -n 5
```

La IP se identificó contando peticiones por origen y revisando user-agents (`awk '{print $1}' | sort | uniq -c | sort -rn`).

![Primera petición de WPScan desde 192.168.72.131](screenshots/tarea01_1.png)
*Primera petición de WPScan desde 192.168.72.131*


## Tarea 2 — Intentos de credential stuffing

**Respuesta:** `[T2]`

```bash
grep "^192.168.72.131 " /tmp/apache_all.log | grep -E "POST /(wp-login|xmlrpc)" | awk '{print $4, $7, $9, $10}'
```

[T2] `POST /wp-login.php` con respuesta 200 (fallidos) entre 09:10:04 y 09:10:06. Los 3 `POST /xmlrpc.php` devolvieron 420 bytes idénticos y el `debug.log` indica que la extensión XML de PHP no estaba disponible, por lo que fueron comprobaciones y no intentos. Los dos 302 de las 09:16 pertenecen al exploit.

![Conteo de POST a wp-login.php y xmlrpc.php](screenshots/tarea02_1.png)
*Conteo de POST a wp-login.php y xmlrpc.php*

![Intentos de login separados por user-agent, código y minuto](screenshots/tarea02_2.png)
*Intentos de login separados por user-agent, código y minuto*

![Horas y tamaños de respuesta de los intentos de WPScan (1/2)](screenshots/tarea02_3.png)
*Horas y tamaños de respuesta de los intentos de WPScan (1/2)*

![Horas y tamaños de respuesta de los intentos de WPScan (2/2)](screenshots/tarea02_4.png)
*Horas y tamaños de respuesta de los intentos de WPScan (2/2)*


## Tarea 3 — CVEs encadenados

**Respuesta:** `[T3]`

Cadena `wp2shell`: confusión de rutas en el endpoint batch de la REST API ([T3]) encadenada con inyección SQL en `WP_Query` vía `author__not_in` ([T3]). Afecta a WordPress 7.0.0 y 7.0.1 (el sitio reportaba `WordPress/7.0`).

Evidencia en los logs: `POST /?rest_route=/batch/v1` con user-agent `wp2shell`. HTB acepta la respuesta con el orden [T3] (inyección SQL) y [T3] (confusión de rutas), separados por coma.

![Peticiones batch/v1 del exploit wp2shell](screenshots/tarea03_1.png)
*Peticiones batch/v1 del exploit wp2shell*


## Tarea 4 — Momento de la explotación

**Respuesta:** `[T4]`

Las primeras peticiones `POST /?rest_route=/batch/v1` del exploit llegan a las [T4], y `wp-content/debug.log` registra en ese instante las advertencias de `class-wp-rest-server.php` (líneas 1836 y 1848) propias de la confusión de rutas del endpoint batch. HTB toma ese momento como el inicio de la explotación. La inyección SQL completa (`UNION ALL SELECT`) y el `wp_insert_user` aparecen después, a las 09:16:04.

![debug.log: advertencias del sondeo batch](screenshots/tarea04_1.png)
*debug.log: advertencias del sondeo batch*

![debug.log: traza de la inyección SQL a través de serve_batch_request_v1](screenshots/tarea04_2.png)
*debug.log: traza de la inyección SQL a través de serve_batch_request_v1*

![debug.log: wp_insert_user (creación de un administrador)](screenshots/tarea04_3.png)
*debug.log: wp_insert_user (creación de un administrador)*

![debug.log: eventos de la explotación](screenshots/tarea04_4.png)
*debug.log: eventos de la explotación*


## Tarea 5 — Timestamp falsificado

**Respuesta:** `[T5]`

El payload SQL del `debug.log` está en hexadecimal:

```bash
echo 323032302d30312d30312030303a30303a3030 | xxd -r -p
```

![Payload SQL de la inyección con valores codificados en hexadecimal](screenshots/tarea05_1.png)
*Payload SQL de la inyección con valores codificados en hexadecimal*


## Tarea 6 — Primer RCE a nivel de sistema operativo

**Respuesta:** `[T6]`

Primera ejecución de comandos con el parámetro `c=id` sobre `wp2shell_3bc0ab20.php`.

![Subida de plugin y primeros comandos de la shell](screenshots/tarea06_1.png)
*Subida de plugin y primeros comandos de la shell*


## Tarea 7 — Web shell principal

**Respuesta:** `[T7]`

Es el plugin usado entre 09:16:24 y 09:18:38 para ejecutar `pwd`, `uname -a`, `ls -la`, `cat /etc/passwd` y `ps aux`. La ruta aparece en el `cd` que ejecuta el atacante.

![Comandos ejecutados por la shell principal](screenshots/tarea07_1.png)
*Comandos ejecutados por la shell principal*


## Tarea 8 — Login privilegiado por reutilización de contraseña

**Respuesta:** `[T8]`

```bash
grep -a "Accepted" '[root]/var/log/auth.log'
```

`Accepted password for root from 192.168.72.131` a las [T8] (siguen 09:32:06 y 09:33:41).

![auth.log: logins aceptados por contraseña como root desde 192.168.72.131](screenshots/tarea08_1.png)
*auth.log: logins aceptados por contraseña como root desde 192.168.72.131*


## Tarea 9 — Persistencia

**Respuesta:** `[T9]`

```bash
grep authorized_keys bodyfile/bodyfile.txt
date -u -d @1785490327     # Fri Jul 31 09:32:07 UTC 2026
```

El archivo existía desde enero de 2026 pero su `mtime` es 09:32:07, un segundo después del segundo login SSH del atacante.

![Clave SSH del archivo de persistencia y entradas del bodyfile](screenshots/tarea09_1.png)
*Clave SSH del archivo de persistencia y entradas del bodyfile*

![Conversión de epoch a fecha UTC](screenshots/tarea09_2.png)
*Conversión de epoch a fecha UTC*

![Archivos modificados desde el 30/Jul](screenshots/tarea09_3.png)
*Archivos modificados desde el 30/Jul*


## Tarea 10 — Archivo con credenciales de base de datos

**Respuesta:** `[T10]`

`.bash_history` de root: `cat [T10]`.

![Historial de root: lectura de configuración de WordPress](screenshots/tarea10_1.png)
*Historial de root: lectura de configuración de WordPress*


## Tarea 11 — Comando de volcado de todas las bases

**Respuesta:** `[T11]`

`.bash_history` de root muestra dos intentos consecutivos: primero con `wpuser` y luego con `root`, seguido de `ls -la config.sql`. Se elige el de `root` porque `wpuser` normalmente solo accede a la base de WordPress.

> Limitación: auditd y el log de MySQL del triage no cubren la hora del ataque (solo la recolección del 1 de agosto), por lo que no hay confirmación independiente.

![Historial de root: comandos de volcado de bases de datos](screenshots/tarea11_1.png)
*Historial de root: comandos de volcado de bases de datos*

![Cola de los historiales de root y cyberjunkie](screenshots/tarea11_2.png)
*Cola de los historiales de root y cyberjunkie*


## Tarea 12 — Momento del volcado exitoso

**Respuesta:** `[T12]`

```bash
grep config.sql bodyfile/bodyfile.txt
# 0|/root/config.sql|...|1487161|atime=1785490421|mtime=1785490120|ctime=1785490120|crtime=1785490043
date -u -d @1785490120     # 09:28:40 UTC (última escritura)
date -u -d @1785490043     # [T12] UTC (creación)
```

El `bodyfile` da `crtime` [T12] (el archivo se crea al ejecutarse el volcado), `mtime` y `ctime` 09:28:40 y `atime` 09:33:41. HTB acepta [T12] como momento del volcado. Tamaño final: 1.487.161 bytes.

![bodyfile: entrada del archivo de volcado con sus tiempos](screenshots/tarea12_1.png)
*bodyfile: entrada del archivo de volcado con sus tiempos*

![auditd: rangos de tiempo de los logs (solo el 1 de agosto)](screenshots/tarea12_2.png)
*auditd: rangos de tiempo de los logs (solo el 1 de agosto)*

![auditd: sin coincidencias para el archivo de volcado](screenshots/tarea12_3.png)
*auditd: sin coincidencias para el archivo de volcado*

![error.log de MySQL: solo un arranque del 1 de agosto](screenshots/tarea12_4.png)
*error.log de MySQL: solo un arranque del 1 de agosto*

![auditd: coincidencia ruidosa (hora del triage)](screenshots/tarea12_5.png)
*auditd: coincidencia ruidosa (hora del triage)*

![auditd: sin ejecuciones registradas](screenshots/tarea12_6.png)
*auditd: sin ejecuciones registradas*

![auditd: búsqueda filtrada sin resultados](screenshots/tarea12_7.png)
*auditd: búsqueda filtrada sin resultados*


## Tarea 13 — Administrador de WordPress creado

**Respuesta:** `[T13]`

El exploit se ejecutó dos veces. El primer usuario (`wp2_9340b7bbc696`) duró unos 4 segundos. El segundo (`[T13]`) operó de 09:16:20 a 09:18:38, y es el que subió el plugin `wp2shell_[T7]`. La shell lo elimina al final (`delete_user=[T13]`).

![Subida de plugin y primeros comandos de la shell](screenshots/tarea06_1.png)
*Subida de plugin y primeros comandos de la shell*

![Comandos ejecutados por la shell principal](screenshots/tarea07_1.png)
*Comandos ejecutados por la shell principal*


## Tarea 14 — Usuario y hostname del atacante

**Respuesta:** `[T14]`

El archivo contiene una sola clave RSA y su comentario final es `[T14]`. HTB espera el formato con coma: `[T14]`.

![Archivo de persistencia: una sola clave, sin otras entradas](screenshots/tarea14_1.png)
*Archivo de persistencia: una sola clave, sin otras entradas*

![Búsqueda de otras referencias al hostname del atacante](screenshots/tarea14_2.png)
*Búsqueda de otras referencias al hostname del atacante*

![Archivos de live_response disponibles](screenshots/tarea14_3.png)
*Archivos de live_response disponibles*


---

## Verificación en HTB

HTB aceptó las 14 tareas y marcó el Sherlock como resuelto (4 de diciembre de 2026, jugador n.º 511).

![HTB: Sherlock ShellForSell resuelto](screenshots/htb_1.png)
*HTB: Sherlock ShellForSell resuelto*

![HTB: tareas 1 a 3 aceptadas](screenshots/htb_2.png)
*HTB: tareas 1 a 3 aceptadas*

![HTB: tareas 4 a 6 aceptadas](screenshots/htb_3.png)
*HTB: tareas 4 a 6 aceptadas*

![HTB: tareas 7 a 9 aceptadas](screenshots/htb_4.png)
*HTB: tareas 7 a 9 aceptadas*

![HTB: tareas 10 a 12 aceptadas](screenshots/htb_5.png)
*HTB: tareas 10 a 12 aceptadas*

![HTB: tareas 13 y 14 aceptadas](screenshots/htb_6.png)
*HTB: tareas 13 y 14 aceptadas*

---

## Conclusión

**Resumen del incidente.** Un atacante ubicado en la misma red interna comenzó enumerando el sitio WordPress con una herramienta de escaneo y probó un conjunto de credenciales sin éxito. Después aprovechó una cadena de vulnerabilidades del propio núcleo de WordPress para crearse una cuenta de administrador y subir un plugin malicioso que le dio una web shell. Con ella ejecutó comandos en el servidor, leyó la configuración del sitio y encontró las credenciales de la base de datos. Más tarde reutilizó una contraseña para entrar por SSH como root, volcó todas las bases de datos y dejó una clave SSH propia para conservar el acceso. Todo ocurrió en menos de media hora.

**Indicadores de compromiso (IOC).**

- Una IP interna que concentra el tráfico de escaneo y de explotación, con los user-agents de la herramienta de escaneo y del exploit.
- Peticiones masivas a `wp-login.php` y llamadas al endpoint batch de la REST API.
- Plugins con nombre `wp2shell_*` y cuentas de WordPress con prefijo `wp2_*`, creadas y eliminadas durante el ataque.
- Logins SSH como root desde esa misma IP y una clave SSH que el administrador no puso.
- Un archivo de volcado de bases de datos creado en el directorio de root.

**Recomendaciones.**

- Actualizar WordPress a una versión corregida y bloquear el endpoint batch de la REST API mientras no se actualice.
- No reutilizar contraseñas entre el blog y el sistema; usar contraseñas únicas y un gestor.
- Desactivar el acceso SSH de root por contraseña y usar solo llaves, revisando periódicamente las claves autorizadas.
- Dar a la base de datos de WordPress un usuario con los mínimos privilegios y proteger el archivo de configuración.
- Restringir la escritura en los directorios de plugins y subidas.
- Centralizar los logs y ampliar las reglas de auditd: en este caso no quedó registrado el uso de la herramienta de volcado.

**Aprendizaje.** El ejercicio muestra cómo, con solo logs, historiales y la línea de tiempo de archivos, se puede reconstruir un ataque completo: desde el primer escaneo hasta la persistencia. Un fallo de configuración (la contraseña reutilizada) permitió pasar de una aplicación web comprometida al control total del sistema.


## Capturas

Todas las capturas están en `screenshots/`, con prefijo por número de tarea.


## Anexo: historial de comandos de root

![Historial de root, parte 1](screenshots/anexo_1.png)
*Historial de root, parte 1*

![Historial de root, parte 2](screenshots/anexo_2.png)
*Historial de root, parte 2*

![Historial de root, parte 3](screenshots/anexo_3.png)
*Historial de root, parte 3*
