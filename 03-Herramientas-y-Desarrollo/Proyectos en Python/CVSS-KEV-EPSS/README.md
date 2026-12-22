# EDB-NEXUS CVSS-KEV-EPSS

**Herramienta de evaluación y priorización de vulnerabilidades de ciberseguridad.**

## 1. Descripción

EDB-NEXUS CVSS-KEV-EPSS es una herramienta desarrollada en Python para analizar y priorizar vulnerabilidades mediante la integración de tres fuentes y estándares de información:

- **CVSS:** evaluación de la severidad técnica de una vulnerabilidad.
- **CISA KEV:** identificación de vulnerabilidades conocidas y explotadas.
- **EPSS:** estimación de la probabilidad de explotación de una vulnerabilidad.

El propósito es facilitar la evaluación técnica y apoyar la toma de decisiones sobre la remediación de vulnerabilidades.

## 2. Características principales

- Análisis de vectores CVSS 3.x y 4.0.
- Consulta del catálogo CISA Known Exploited Vulnerabilities.
- Consulta de probabilidades EPSS mediante FIRST.
- Priorización de vulnerabilidades mediante niveles P0 a P4.
- Consideración de la criticidad del activo.
- Procesamiento de archivos CSV.
- Exportación de resultados en CSV y JSON.
- Caché local del catálogo CISA KEV.
- Validación de identificadores CVE.
- Manejo de errores de conexión y consultas.

## 3. Tecnologías utilizadas

- Python 3.10 o superior.
- Biblioteca CVSS 3.6.
- API FIRST EPSS.
- Catálogo CISA KEV.
- Biblioteca estándar de Python.

## 4. Instalación

Clonar el repositorio:

```bash
git clone https://github.com/edb-nexus/Portafolio-Profesional-Ciberseguridad.git
```

Entrar en el directorio del proyecto:

```bash
cd CVSS-KEV-EPSS
```

Crear un entorno virtual:

```bash
python3 -m venv .venv
```

Activar el entorno:

```bash
source .venv/bin/activate
```

Instalar dependencias:

```bash
pip install -r requirements.txt
```

## 5. Uso

### Análisis individual

```bash
python cvss_tool.py \
-c CVE-2021-44228 \
-v "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" \
--criticidad alta
```

### Exportar resultados

```bash
python cvss_tool.py \
-c CVE-2021-44228 \
-v "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" \
--criticidad alta \
--output-csv reports/resultado.csv \
--output-json reports/resultado.json
```

### Analizar un archivo CSV

El archivo de entrada debe contener las columnas:

| cve | vector | criticidad |
|---|---|---|
| CVE-2021-44228 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H | alta |

Ejecutar:

```bash
python cvss_tool.py --csv vulnerabilidades.csv
```

## 6. Modelo de priorización

La herramienta utiliza la siguiente clasificación:

| Prioridad | Criterio general |
|---|---|
| P0 | Vulnerabilidad incluida en CISA KEV |
| P1 | Severidad crítica o prioridad elevada por reglas |
| P2 | Severidad alta |
| P3 | Severidad media o elevada por EPSS |
| P4 | Severidad baja |

La probabilidad EPSS igual o superior a 0.50 puede elevar la prioridad. La criticidad alta del activo también puede elevar determinados niveles.

Estas reglas constituyen una política de priorización definida para el proyecto y no sustituyen el análisis contextual de riesgos.

## 7. Pruebas

Ejecutar las pruebas automatizadas:

```bash
python -m unittest discover -s tests -v
```

Las pruebas incluyen:

- Validación de identificadores CVE.
- Cálculo CVSS 3.1.
- Cálculo CVSS 4.0.
- Reglas de priorización KEV.
- Priorización por severidad.
- Evaluación de EPSS.
- Criticidad de activos.

## 8. Estructura del proyecto

```text
CVSS-KEV-EPSS/
├── cvss_tool.py
├── requirements.txt
├── README.md
├── .gitignore
├── data/
├── reports/
└── tests/
    └── test_cvss_tool.py
```

## 9. Consideraciones técnicas

- Se requiere conexión a Internet para consultar CISA KEV y FIRST EPSS.
- El catálogo KEV se almacena temporalmente en caché local.
- Si EPSS no está disponible, la herramienta informa del error y no interpreta el dato como cero.
- Las prioridades son orientativas y deben complementarse con el contexto del activo y el entorno evaluado.
- Los resultados no representan una auditoría de seguridad completa.

## 10. Autoría

**EDB-NEXUS Cyber Academy & Cybersecurity Consulting**

Proyecto de desarrollo técnico orientado a la automatización del análisis y priorización de vulnerabilidades.

**Repositorio:** [Portafolio profesional de Ciberseguridad](https://github.com/edb-nexus/Portafolio-Profesional-Ciberseguridad)

---

*Proyecto educativo y de desarrollo técnico en ciberseguridad.*
