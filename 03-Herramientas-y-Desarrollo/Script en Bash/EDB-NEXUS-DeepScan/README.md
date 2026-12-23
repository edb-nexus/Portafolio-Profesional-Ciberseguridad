## EDB-NEXUS DeepScan v6

Herramienta de reconocimiento de servicios y evaluación técnica inicial de seguridad para sistemas autorizados. Desarrollada en Bash y Nmap, con procesamiento de resultados XML y generación de un informe HTML autocontenido.

## Características principales

- Escaneo TCP de los 1.000 puertos más comunes por defecto.
- Opción de escaneo TCP completo (1–65535).
- Identificación de servicios y versiones.
- Comprobaciones selectivas de servicios web.
- Ejecución de scripts NSE seleccionados para evaluación de seguridad.
- Revisión de configuraciones TLS y cifrados.
- Procesamiento de resultados XML.
- Extracción de referencias CVE candidatas encontradas en los resultados.
- Generación de un único informe HTML.
- Registro del estado de cada fase e incidencias de ejecución.
- Gestión de archivos temporales y protección contra sobrescritura de informes existentes.

## Requisitos

- Linux.
- Bash.
- Nmap.
- Python 3.
- Permisos de administrador mediante `sudo`.

## Instalación

Clona el repositorio:

```bash
git clone https://github.com/edb-nexus/Portafolio-Profesional-Ciberseguridad.git
```

Accede al directorio de la herramienta:

    cd "Portafolio-Profesional-Ciberseguridad/03-Herramientas-y-Desarrollo/Script en Bash/EDB-NEXUS-DeepScan"

Comprueba las dependencias:

    nmap --version
    python3 --version

Consulta la ayuda:






 ./edb-nexus-deepscan.sh --help
## Fases de análisis

| Fase | Descripción |
|---|---|
| Fase 1 — TCP | Detección de puertos TCP abiertos e identificación de servicios y versiones. |
| Fase 2 — Web | Comprobaciones selectivas de servicios web detectados. |
| Fase 3 — NSE | Ejecución de scripts NSE seleccionados para evaluación de seguridad. |
| Fase 4 — TLS | Evaluación de configuraciones y cifrados TLS en servicios detectados. |

## Uso

### Escaneo TCP predeterminado

    sudo ./edb-nexus-deepscan.sh 192.168.1.10

Analiza los 1.000 puertos TCP más comunes utilizando el perfil `-T3`.

### Escaneo TCP completo

    sudo ./edb-nexus-deepscan.sh --full-tcp 192.168.1.10

Examina los puertos TCP del 1 al 65535.



Las fases posteriores dependen de los resultados de la fase TCP. Cuando no existen puertos aplicables, una fase puede marcarse como `NO_APLICA`.

## Estados de ejecución

- `COMPLETADA`: la fase terminó correctamente.
- `INCOMPLETA`: la fase no pudo finalizar satisfactoriamente.
- `NO_APLICA`: no existen condiciones para ejecutar la fase.
- `OMITIDA_POR_FASE1_INCOMPLETA`: la fase se omitió debido a una fase TCP incompleta.
- `NO_EJECUTADA`: la fase no llegó a ejecutarse.

## Informe HTML

Los informes se guardan en el directorio desde el que se ejecuta la herramienta:

    EDB-NEXUS-Reports/

El nombre del archivo sigue este formato:

    EDB-NEXUS-DeepScan_<IP>_<fecha>.html

El informe incluye:

- Resumen del análisis.
- Estados de las fases.
- Puertos y servicios detectados.
- Referencias CVE candidatas extraídas.
- Resultados de scripts NSE.
- Información sobre TLS.
- Incidencias de ejecución.
- Resultados técnicos y salidas disponibles.
- Recomendaciones y limitaciones.

## Interpretación de resultados

Las referencias CVE encontradas se consideran candidatas y requieren validación adicional. La identificación de una versión o referencia CVE no demuestra por sí sola que exista una vulnerabilidad explotable.

La herramienta no realiza una correlación exhaustiva con el inventario de paquetes del sistema ni confirma la explotabilidad de las vulnerabilidades.

La ausencia de referencias CVE en el informe no significa que el sistema esté libre de vulnerabilidades.

## Seguridad y manejo de archivos

- Requiere autorización expresa antes de iniciar el análisis.
- Utiliza permisos de administrador para ejecutar Nmap.
- Aplica permisos restrictivos a los archivos generados.
- Gestiona los archivos temporales durante la ejecución.
- Evita sobrescribir informes existentes.
- El escaneo TCP completo requiere una confirmación adicional del alcance.

## Limitaciones

- Analiza exclusivamente TCP; no realiza escaneos UDP.
- Acepta una única dirección IP por ejecución.
- Las comprobaciones dependen de los servicios y puertos detectados.
- Los resultados requieren interpretación y validación profesional.
- No sustituye una auditoría integral de seguridad ni una prueba de penetración completa.

## Pruebas

Durante el desarrollo se realizaron comprobaciones de:

- Sintaxis Bash.
- Sintaxis y estructura del código Python integrado.
- Análisis estático con ShellCheck.
- Procesamiento de resultados XML.
- Clasificación de estados de ejecución.
- Manejo de fases incompletas y no aplicables.
- Gestión de archivos temporales.
- Protección contra sobrescritura.
- Ejecución de pruebas locales.

## Uso responsable

Esta herramienta está destinada exclusivamente a actividades de aprendizaje, reconocimiento técnico y evaluación de seguridad sobre sistemas propios o aquellos para los que exista autorización expresa.

El usuario es responsable de verificar el alcance autorizado y cumplir las leyes y políticas aplicables.

---

**Desarrollado por EDB-NEXUS Cyber Academy & Cybersecurity Consulting.**

Repositorio: https://github.com/edb-nexus/Portafolio-Profesional-Ciberseguridad
