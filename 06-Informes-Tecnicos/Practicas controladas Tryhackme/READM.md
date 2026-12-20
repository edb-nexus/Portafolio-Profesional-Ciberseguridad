# 06 — Informes Técnicos

![Sección](https://img.shields.io/badge/Secci%C3%B3n-Informes%20T%C3%A9cnicos-blue)
![Enfoque](https://img.shields.io/badge/Enfoque-Pentesting%20%7C%20An%C3%A1lisis%20de%20Vulnerabilidades-critical)
![Uso](https://img.shields.io/badge/Uso-Educativo%20%2F%20Portafolio-yellow)

> Índice central de informes técnicos, write-ups y análisis de vulnerabilidades realizados en entornos de laboratorio controlados (TryHackMe, HackTheBox y Exploit Exercises / Nebula).

---

## 🎯 ¿Qué demuestra esta sección?

- **Metodología completa:** reconocimiento → análisis de vulnerabilidades → explotación → post-explotación → escalada de privilegios → recomendaciones.
- **Documentación profesional:** cabeceras de control de documento, versionado, clasificación y evidencias visuales paso a paso.
- **Cobertura técnica amplia:** Windows, Linux, Active Directory, aplicaciones web, servicios expuestos, movimiento lateral y escalada local.
- **Comunicación de riesgos:** conclusiones claras, impacto y recomendaciones de mitigación orientadas a un lector técnico o directivo.

---

## 📂 Catálogo de informes

| Reto | Plataforma | SO / Categoría | Técnicas principales | Código | Estado |
|---|---|---|---|---|---|
| [Alfred](./TryHackMe-Alfred/) | TryHackMe | Windows / CI/CD | Jenkins credenciales por defecto → RCE vía Build Step → Meterpreter | `MQ-HM-ALFRED` | ✅ Completado |
| [Blue](./TryHackMe-Blue/) | TryHackMe | Windows / SMB | MS17-010 EternalBlue → SYSTEM → hashdump → cracking NTLM | `MQ-HM-BLUE` | ✅ Completado |
| [Nebula](./TryHackMe-Nebula/) | Exploit Exercises | Linux / Escalada local | SUID, `$PATH` hijacking, cron, permisos débiles, PCAP, cracking | `MQ-HM-NEBULA` | 🟡 En progreso |
| [Game Zone](./TryHackMe-GameZone/) | TryHackMe | Linux / Web | SQL Injection → cracking SHA-256 → túnel SSH → Webmin 1.580 | `MQ-HM-GAMEZONE` | ✅ Completado |
| [Steel Mountain](./TryHackMe-SteelMountain/) | TryHackMe | Windows / HFS | CVE-2014-6287 (HFS 2.3) → PowerUp → abuso de servicio → SYSTEM | `MQ-HM-STEELMOUNTAIN` | ✅ Completado |
| [Vulnversity (University)](./TryHackMe-Vulnversity/) | TryHackMe | Linux / Web | Bypass de extensión de archivo → reverse shell → SUID `systemctl` | `MQ-HM-VULNUNI` | ✅ Completado |
| [DarkCorp](./HTB-DarkCorp/) | HackTheBox | Active Directory (Insane) | Roundcube XSS → SQLi PostgreSQL → NTLM Relay → DNSAdmins → SYSTEM | `MQ-HM-DARKCORP` | ✅ Completado |

> 💡 **Nota:** Cada carpeta contiene su propio `README.md` con el detalle técnico y el PDF original del informe. Las imágenes y evidencias se almacenan en la subcarpeta `img/` de cada reto.

---

## 🧠 Matriz de habilidades demostradas

| Habilidad | Retos donde se evidencia |
|---|---|
| **Reconocimiento y enumeración** | Alfred, Blue, Game Zone, Steel Mountain, Vulnversity |
| **Explotación web (SQLi / File Upload / XSS)** | Game Zone, Vulnversity, DarkCorp |
| **Explotación de servicios Windows (SMB / HFS)** | Blue, Steel Mountain |
| **Explotación de CI/CD (Jenkins)** | Alfred |
| **Escalada de privilegios en Linux** | Nebula, Vulnversity |
| **Escalada de privilegios en Windows** | Alfred, Steel Mountain |
| **Active Directory y movimiento lateral** | DarkCorp |
| **Túneles SSH y pivoting** | Game Zone |
| **Cracking de hashes** | Blue (NTLM), Game Zone (SHA-256) |
| **Análisis de tráfico y PCAP** | Nebula |
| **Documentación y comunicación de riesgos** | Todos los informes |

---

## 🧰 Herramientas globales utilizadas

**Reconocimiento:** `Nmap`, `Gobuster`, `Rustscan`, `Burp Suite`  
**Explotación web:** `SQLMap`, `Burp Intruder`, scripts personalizados  
**Windows / AD:** `Metasploit`, `PowerUp`, `winPEAS`, `BloodHound`, `evil-winrm`, `Impacket`, `Responder`, `krbrelayx`  
**Linux:** `find`, `GTFOBins`, `John The Ripper`, `Hashcat`, `Netcat`, `SSH`  
**Post-explotación:** `Meterpreter`, `hashdump`, `kiwi`, `sc`, `netstat`  
**Documentación:** `Markdown`, `Git`, plantillas de informe controlado

---

## ⚠️ Nota sobre las plantillas

Los informes siguen la **plantilla de informe de Hacker Mentor Academy**, adaptada con fines educativos y de portafolio. El contenido técnico, los comandos, las evidencias visuales y las conclusiones son de **elaboración propia**.

---

## ⚖️ Compromiso ético

- Todos los procedimientos se realizaron en **entornos de laboratorio controlados** (TryHackMe, HackTheBox, Exploit Exercises).
- Las **flags aparecen redactadas** en las versiones públicas para no spoilear los retos.
- Las **IPs y dominios** mostrados son efímeros del laboratorio y no corresponden a sistemas reales.
- No se publican credenciales reales, tokens ni datos sensibles de terceros.
- Si detectas algún contenido que infrinja esta política, contacta conmigo y lo retiraré de inmediato.

---




