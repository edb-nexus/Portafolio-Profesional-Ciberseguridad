
#!/usr/bin/env python3
"""
EDB-NEXUS CVSS-KEV-EPSS
Herramienta de evaluacion y priorizacion de vulnerabilidades.

Python 3.10+
"""

import argparse
import csv
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from cvss import CVSS3, CVSS4


KEV_URL = (
    "https://www.cisa.gov/sites/default/files/csv/"
    "known_exploited_vulnerabilities.csv"
)

BASE_DIR = Path(__file__).resolve().parent
KEV_CACHE = BASE_DIR / "data" / "kev_cache.csv"
CACHE_MAX_AGE = 86400
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def validate_cve(cve):
    cve = cve.strip().upper()
    if not CVE_PATTERN.fullmatch(cve):
        raise ValueError("Formato CVE no valido: " + cve)
    return cve


def load_kev(refresh=False):
    """Descarga o lee el catalogo CISA KEV."""

    KEV_CACHE.parent.mkdir(parents=True, exist_ok=True)

    cache_valid = (
        KEV_CACHE.exists()
        and time.time() - KEV_CACHE.stat().st_mtime < CACHE_MAX_AGE
    )

    if refresh or not cache_valid:
        try:
            request = urllib.request.Request(
                KEV_URL,
                headers={"User-Agent": "EDB-NEXUS-CVSS-KEV-EPSS/1.0"}
            )

            with urllib.request.urlopen(request, timeout=30) as response:
                content = response.read()

            if not content:
                raise ValueError("El catalogo KEV esta vacio.")

            temporary = KEV_CACHE.with_suffix(".tmp")
            temporary.write_bytes(content)
            temporary.replace(KEV_CACHE)

        except Exception as error:
            if not KEV_CACHE.exists():
                raise RuntimeError(
                    "No se pudo descargar CISA KEV y no hay cache disponible: "
                    + str(error)
                )

            print(
                "[AVISO] No se pudo actualizar KEV. "
                "Se utilizara la cache existente.",
                file=sys.stderr
            )

    vulnerabilities = set()

    with KEV_CACHE.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames or "cveID" not in reader.fieldnames:
            raise ValueError("Formato inesperado del catalogo CISA KEV.")

        for row in reader:
            value = row.get("cveID", "").strip().upper()
            if value:
                vulnerabilities.add(value)

    return vulnerabilities


def get_epss(cve, cache):
    """Consulta FIRST EPSS. None significa que no se obtuvo el dato."""

    if cve in cache:
        return cache[cve]

    params = urllib.parse.urlencode({"cve": cve})
    url = "https://api.first.org/data/v1/epss?" + params

    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "EDB-NEXUS-CVSS-KEV-EPSS/1.0"}
        )

        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))

        records = data.get("data", [])

        if not records:
            cache[cve] = (None, "EPSS no disponible para este CVE")
            return cache[cve]

        value = float(records[0]["epss"])

        if not 0 <= value <= 1:
            raise ValueError("Valor EPSS fuera del rango esperado.")

        cache[cve] = (value, None)

    except Exception as error:
        cache[cve] = (None, str(error))

    return cache[cve]


def calculate_cvss(vector):
    """Calcula puntuacion y severidad CVSS 3.x o 4.0."""

    vector = vector.strip()

    if vector.startswith("CVSS:3."):
        calculator = CVSS3(vector)
        version = "3.x"

    elif vector.startswith("CVSS:4.0/"):
        calculator = CVSS4(vector)
        version = "4.0"

    else:
        raise ValueError("Solo se admiten vectores CVSS 3.x y 4.0.")

    scores = calculator.scores()
    severities = calculator.severities()

    return version, float(scores[0]), severities[0].strip()


def prioritize(severity, is_kev, epss, criticality):
    """Asigna prioridad P0-P4 segun la politica del proyecto."""

    if is_kev:
        return "P0"

    priorities = {
        "Critical": "P1",
        "High": "P2",
        "Medium": "P3",
        "Low": "P4",
        "None": "P4"
    }

    priority = priorities.get(severity, "P4")

    # EPSS igual o superior al 50% aumenta un nivel.
    if epss is not None and epss >= 0.50:
        if priority == "P4":
            priority = "P3"
        elif priority == "P3":
            priority = "P2"
        elif priority == "P2":
            priority = "P1"

    # Los activos de criticidad alta pueden elevar la prioridad.
    criticality = criticality.strip().lower()

    if criticality in ("alta", "high", "critica", "critical"):
        if priority in ("P2", "P3"):
            priority = "P1"

    return priority


def analyze(cve, vector, criticality, kev_set, epss_cache):
    cve = validate_cve(cve)
    version, score, severity = calculate_cvss(vector)

    is_kev = cve in kev_set
    epss, epss_error = get_epss(cve, epss_cache)

    priority = prioritize(
        severity, is_kev, epss, criticality
    )

    return {
        "cve": cve,
        "cvss_version": version,
        "cvss_score": score,
        "severity": severity,
        "kev": is_kev,
        "epss": epss,
        "epss_error": epss_error,
        "criticality": criticality,
        "priority": priority
    }


def print_result(result):
    print("\n" + "=" * 48)
    print("EDB-NEXUS | ANALISIS DE VULNERABILIDAD")
    print("=" * 48)

    for key, value in result.items():
        if key == "epss" and value is not None:
            value = "{:.6f} ({:.2f}%)".format(value, value * 100)

        print("{}: {}".format(key.upper(), value))

    print("=" * 48)


def main():
    parser = argparse.ArgumentParser(
        description="EDB-NEXUS CVSS + CISA KEV + EPSS"
    )

    parser.add_argument("--csv", help="Archivo CSV de entrada")
    parser.add_argument("-v", "--vector", help="Vector CVSS")
    parser.add_argument("-c", "--cve", help="Identificador CVE")
    parser.add_argument(
        "--criticidad",
        default="media",
        help="Criticidad del activo: baja, media o alta"
    )
    parser.add_argument(
        "--output-csv", help="Exportar resultados a CSV"
    )
    parser.add_argument(
        "--output-json", help="Exportar resultados a JSON"
    )
    parser.add_argument(
        "--refresh-kev",
        action="store_true",
        help="Forzar actualizacion del catalogo KEV"
    )

    args = parser.parse_args()

    if args.csv and (args.vector or args.cve):
        parser.error("Usa --csv o el modo individual, no ambos.")

    if not args.csv and not (args.vector and args.cve):
        parser.error("Indica --csv o proporciona -v y -c.")

    try:
        kev_set = load_kev(args.refresh_kev)
        epss_cache = {}
        results = []

        if args.csv:
            with open(
                args.csv, "r", encoding="utf-8-sig", newline=""
            ) as file:
                reader = csv.DictReader(file)

                required = {"cve", "vector"}
                if not reader.fieldnames or not required.issubset(
                    set(reader.fieldnames)
                ):
                    raise ValueError(
                        "El CSV necesita las columnas cve y vector."
                    )

                for number, row in enumerate(reader, start=2):
                    try:
                        result = analyze(
                            row["cve"],
                            row["vector"],
                            row.get("criticidad", "media"),
                            kev_set,
                            epss_cache
                        )
                        results.append(result)
                        print_result(result)

                    except Exception as error:
                        print(
                            "[ERROR] Fila {}: {}".format(number, error),
                            file=sys.stderr
                        )

        else:
            result = analyze(
                args.cve,
                args.vector,
                args.criticidad,
                kev_set,
                epss_cache
            )
            results.append(result)
            print_result(result)

        if args.output_csv and results:
            with open(
                args.output_csv, "w", encoding="utf-8",
                newline=""
            ) as file:
                writer = csv.DictWriter(
                    file, fieldnames=list(results[0].keys())
                )
                writer.writeheader()
                writer.writerows(results)

            print("\nCSV exportado:", args.output_csv)

        if args.output_json and results:
            with open(
                args.output_json, "w", encoding="utf-8"
            ) as file:
                json.dump(results, file, indent=4, ensure_ascii=False)

            print("\nJSON exportado:", args.output_json)

        if not results:
            print("No se obtuvieron resultados.")

    except Exception as error:
        print("[ERROR]", error, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
