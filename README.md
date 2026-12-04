# ShellForSell — Análisis forense (HTB Sherlock)

**Autor:** Kevin Apablaza

Trabajo adicional: resolución del Sherlock **ShellForSell** de Hack The Box (dificultad Easy), un análisis DFIR de un servidor Linux comprometido a partir de un triage de UAC.

## Contenido

- `writeup.md`: desarrollo paso a paso de las 14 tareas, con comandos y evidencia.
- `screenshots/`: capturas de cada paso.

## Resumen

Un atacante (`192.168.72.131`, máquina `[T14]`) enumeró un WordPress 7.0 con WPScan, explotó la cadena `wp2shell` ([T3]) para crear un administrador y subir un plugin con web shell, obtuvo acceso SSH como root por reutilización de contraseña, volcó todas las bases de datos y dejó persistencia con una clave SSH.

## Herramientas

Kali Linux, `grep`, `awk`, `zcat`, `sort`, `uniq`, `xxd`, `date` y el triage de UAC.

## Nota

Versión censurada: las respuestas del laboratorio se omiten porque el Sherlock sigue activo en HTB. Las horas están en UTC. El archivo del desafío y su contraseña no se incluyen en este repositorio.
