# Priorización de Vulnerabilidades: CISA KEV y EPSS

## EDB-NEXUS | Análisis de Vulnerabilidades

### 1. Introducción

La priorización de vulnerabilidades permite determinar cuáles debilidades requieren atención primero, considerando factores técnicos y el contexto de seguridad de los activos.

Dos recursos importantes para este proceso son el catálogo CISA KEV y el modelo EPSS.

### 2. CISA KEV

El catálogo Known Exploited Vulnerabilities (KEV), publicado por CISA, reúne vulnerabilidades que cuentan con evidencia de explotación activa.

Su consulta permite identificar vulnerabilidades que representan una amenaza observada en entornos reales.

**Aplicaciones:**
- Identificar vulnerabilidades con explotación conocida.
- Apoyar la priorización de tareas de remediación.
- Consultar fechas y recomendaciones de mitigación.
- Complementar los resultados de los análisis de vulnerabilidades.

### 3. EPSS

El Exploit Prediction Scoring System (EPSS), desarrollado por FIRST, estima la probabilidad de que una vulnerabilidad sea explotada en el entorno real durante los próximos 30 días.

Su puntuación se expresa entre 0 y 1, y puede representarse como un porcentaje.

**Aplicaciones:**
- Estimar la probabilidad de explotación.
- Comparar vulnerabilidades según su probabilidad estimada.
- Complementar la evaluación de severidad CVSS.
- Apoyar decisiones de priorización.

### 4. Integración de CVSS, KEV y EPSS

Estos recursos proporcionan perspectivas diferentes:

| Recurso | Qué aporta |
|---|---|
| CVSS | Severidad técnica de la vulnerabilidad. |
| CISA KEV | Evidencia de explotación conocida. |
| EPSS | Probabilidad estimada de explotación a 30 días. |

La combinación de estos indicadores permite construir una evaluación más completa que utilizar únicamente la puntuación CVSS.

Es importante recordar que EPSS es una estimación probabilística y que la presencia de una vulnerabilidad en KEV no determina por sí sola el impacto en una organización específica.

### 5. Fuentes de información

- CISA Known Exploited Vulnerabilities: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST EPSS: https://www.first.org/epss/
- FIRST CVSS: https://www.first.org/cvss/
- NVD: https://nvd.nist.gov/

### 6. Aplicación en proyectos de desarrollo

Estos indicadores pueden integrarse en herramientas automatizadas para consultar vulnerabilidades, obtener puntuaciones y generar criterios de priorización.

Entre las posibilidades de desarrollo se encuentran:

- Consulta de información CVE.
- Integración de puntuaciones CVSS.
- Consulta del catálogo CISA KEV.
- Obtención de puntuaciones EPSS.
- Clasificación de vulnerabilidades.
- Generación de reportes técnicos.

### 7. Objetivo de aprendizaje

Desarrollar competencias para interpretar e integrar indicadores de severidad y explotación, facilitando la priorización de vulnerabilidades y la toma de decisiones en procesos de gestión de riesgos.

**EDB-NEXUS | Ciberseguridad y Consultoría.**
