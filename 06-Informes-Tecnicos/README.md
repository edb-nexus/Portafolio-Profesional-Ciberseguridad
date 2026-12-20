# Reto TryHackMe — Alfred

**Plataforma:** TryHackMe (lab) · **Categoría:** Pentesting Windows / Jenkins  
**Fecha:** 20/12/2025 · **Código:** MQ-HM-ALFRED · **Versión:** 2.1  
**Documento PDF:** [Informe_Alfred.pdf](./Informe_Alfred.pdf)  
**Plantilla:** Hacker Mentor Academy

---

## 🎯 Objetivo

Explotar un Servidor Windows con Jenkins expuesto en el puerto 8080, obtener acceso inicial mediante credenciales por defecto y escalar privilegios hasta `alfred\bruce`.

## 🧰 Herramientas

`Nmap` · `Nishang (Invoke-PowerShellTcp)` · `Netcat` · `Python http.server` · `Metasploit (msfvenom, multi/handler)` · `Jenkins (consola web)`

## 📋 Resumen del proceso

1. **Reconocimiento** — `nmap -sC -sV -Pn 10.67.142.249`. El host no responde a ping, se usa `-Pn`. Puertos: **80/tcp (IIS 7.5)**, **3389/tcp (RDP, tcpwrapped)**, **8080/tcp (Jetty 9.4.z → Jenkins)**.
2. **Análisis de vulnerabilidad** — Panel de login de Jenkins en `:8080`. Se prueban credenciales por defecto `admin:admin` → acceso concedido por mala configuración.
3. **Explotación** — Con la consola de Jenkins disponible:
   - Se descarga `Invoke-PowerShellTcp.ps1` (Nishang) y se sirve con `python3 -m http.server 8000`.
   - Se crea un *Freestyle project* con un *Build step* → *Execute Windows batch command* que ejecuta PowerShell para descargar el script y lanzar reverse shell hacia el atacante.
   - Se pone `nc -lvnp 4444` a la escucha y se ejecuta el build → shell como `alfred\bruce`.
4. **Post-explotación** — `whoami` confirma `alfred\bruce`. Se localiza `C:\Users\bruce\Desktop\user.txt` y se obtiene la flag.
5. **Escalada de privilegios** — Generación de `shell.exe` con `msfvenom` (payload `windows/meterpreter/reverse_tcp`, encoder `x86/shikata_ga_nai`), descarga en el objetivo mediante Jenkins y ejecución. Handlers en Metasploit → sesión Meterpreter estable con `load stdapi`.

## 🔍 Hallazgos clave

| Hallazgo | Severidad | Impacto |
|----------|-----------|---------|
| Credenciales por defecto `admin:admin` en Jenkins | 🔴 Alta | Acceso administrativo no autorizado |
| Capacidad de ejecutar comandos en el *Build* de Jenkins | 🔴 Alta | RCE como usuario del servicio |
| Servicio RDP expuesto en 3389 | 🟡 Media | Superficie de ataque adicional |
| Cabecera HTTP con `TRACE` habilitado | 🟢 Baja | Riesgo de trazado cruzado |

## 📚 Lecciones aprendidas

- `-Pn` es imprescindible cuando el host filtra ICMP; un escaneo sin ese flag da un falso negativo.
- Jenkins es un objetivo recurrente cuando está expuesto sin autenticación fuerte; merece una entrada en cualquier checklist de reconocimiento.
- Para sesiones Meterpreter inestables, `load stdapi` ayuda a estabilizar la sesión.
- Documentar paso a paso (con evidencia visual) hace que el informe sea reproducible y verificable por un tercero.

## ⚖️ Nota ética

Realizado íntegramente en **laboratorio de TryHackMe**. La flag de `user.txt` está **redactada** en esta versión pública. Las IPs mostradas (`10.67.142.249`, `192.168.147.223`) son efímeras del entorno de laboratorio.

---
- [← Volver a Informes Técnicos](../README.md)



