#!/usr/bin/env bash
# EDB-NEXUS DeepScan v6 — auditoría autorizada de una IP individual.
# Un único informe HTML autocontenido; salidas temporales eliminadas al terminar.
set -Eeuo pipefail
umask 077

usage() {
  cat <<'USAGE'
EDB-NEXUS DeepScan v6
Uso:
  sudo ./edb-nexus-deepscan.sh <IP>
  sudo ./edb-nexus-deepscan.sh --full-tcp <IP>

Por defecto: 1.000 puertos TCP comunes, perfil Nmap -T3.
--full-tcp: 1–65535 TCP; requiere autorización expresa para ese alcance.
Genera un único archivo: EDB-NEXUS-DeepScan_<IP>_<fecha>.html
USAGE
}
FULL_TCP=0
if [[ ${1:-} == "-h" || ${1:-} == "--help" ]]; then usage; exit 0; fi
if [[ ${1:-} == "--full-tcp" ]]; then FULL_TCP=1; shift; fi
[[ $# -eq 1 ]] || { usage; exit 2; }
[[ $EUID -eq 0 ]] || { echo 'Ejecuta con sudo.'; exit 1; }
for c in nmap python3; do command -v "$c" >/dev/null 2>&1 || { echo "Falta dependencia: $c"; exit 1; }; done
TARGET="$1"
python3 - "$TARGET" <<'PY'
import ipaddress,sys
try: ipaddress.ip_address(sys.argv[1])
except ValueError:
    print('Introduce una única IP IPv4 o IPv6 literal; no se aceptan dominios ni rangos.')
    sys.exit(1)
PY

STAMP="$(date +%Y%m%d_%H%M%S)"
SAFE_TARGET="${TARGET//:/_}"
OUTDIR="$PWD/EDB-NEXUS-Reports"
mkdir -p "$OUTDIR"
REPORT="$OUTDIR/EDB-NEXUS-DeepScan_${SAFE_TARGET}_${STAMP}.html"
TMP=''
REPORT_TMP=''
cleanup() {
  [[ -z "$TMP" ]] || rm -rf -- "$TMP"
  [[ -z "$REPORT_TMP" ]] || rm -f -- "$REPORT_TMP"
}
trap cleanup EXIT
TMP="$(mktemp -d)"
REPORT_TMP="$(mktemp "$OUTDIR/.deepscan-report.XXXXXX")"
BASE="$TMP/scan"
PHASE1_STATUS=NO_EJECUTADA
PHASE2_STATUS=NO_EJECUTADA
PHASE3_STATUS=NO_EJECUTADA
PHASE4_STATUS=NO_EJECUTADA
PHASE1_RC=NA; PHASE2_RC=NA; PHASE3_RC=NA
PHASE4_RC=NA

printf '\n=== EDB-NEXUS DeepScan v6 ===\nObjetivo: %s\n' "$TARGET"
echo 'Solo sistemas y alcances con autorización expresa.'
if (( FULL_TCP )); then
  echo 'Modo: todos los puertos TCP (1–65535); perfil -T3.'
  read -r -p 'Confirma autorización para TODOS los puertos TCP. Escribe ALCANCE-COMPLETO: ' SCOPE
  [[ "$SCOPE" == 'ALCANCE-COMPLETO' ]] || { echo 'Cancelado.'; exit 1; }
  PORT_ARGS=(-p-)
  HOST_TIMEOUT='20m'
else
  echo 'Modo: 1.000 puertos TCP comunes; perfil -T3.'
  PORT_ARGS=(--top-ports 1000)
  HOST_TIMEOUT='8m'
fi
read -r -p 'Escribe AUTORIZO para confirmar permiso de auditoría: ' OK
[[ "$OK" == 'AUTORIZO' ]] || { echo 'Cancelado.'; exit 1; }

xml_complete() {
  python3 - "$1" <<'PY'
import sys,xml.etree.ElementTree as ET
try:
    root=ET.parse(sys.argv[1]).getroot(); fin=root.find('runstats/finished')
    sys.exit(0 if fin is not None and fin.get('exit')=='success' else 1)
except Exception: sys.exit(1)
PY
}

# Fase 1: escaneo principal. -T3 es el perfil normal de Nmap; progreso cada 15 s.
echo
 echo '[1/4] Escaneo TCP y detección moderada de servicios...'
set +e
nmap -v -n -Pn -sT "${PORT_ARGS[@]}" -sV --version-light -T3 --max-retries 1 \
  --reason --host-timeout "$HOST_TIMEOUT" --script-timeout 15s --stats-every 15s \
  -oN "$BASE.nmap" -oX "$BASE.xml" "$TARGET"
PHASE1_RC=$?
set -e
if [[ -s "$BASE.xml" ]] && xml_complete "$BASE.xml" && (( PHASE1_RC == 0 )); then
  PHASE1_STATUS=COMPLETADA
else
  PHASE1_STATUS=INCOMPLETA
  echo 'ADVERTENCIA: la fase 1 no terminó correctamente; no se ejecutarán fases dependientes.'
fi

OPENPORTS=''
if [[ "$PHASE1_STATUS" == 'COMPLETADA' ]]; then
  OPENPORTS="$(python3 - "$BASE.xml" <<'PY'
import sys,xml.etree.ElementTree as ET
root=ET.parse(sys.argv[1]).getroot(); ports=[]
for p in root.findall('.//port'):
 s=p.find('state')
 if p.get('protocol')=='tcp' and s is not None and s.get('state')=='open': ports.append(p.get('portid'))
print(','.join(sorted(set(ports),key=int)))
PY
)"
  if [[ -z "$OPENPORTS" ]]; then
    echo 'No se detectaron puertos TCP abiertos en el alcance examinado.'
    PHASE2_STATUS=NO_APLICA; PHASE3_STATUS=NO_APLICA; PHASE4_STATUS=NO_APLICA
  else
    WEBPORTS="$(python3 - "$BASE.xml" <<'PY'
import sys,xml.etree.ElementTree as ET
root=ET.parse(sys.argv[1]).getroot(); out=set(); usual={'80','443','8000','8008','8080','8081','8443','8888','9000','9443'}; web={'http','https','http-proxy','ssl/http','http-alt','https-alt'}
for p in root.findall('.//port'):
 s=p.find('state'); v=p.find('service')
 if p.get('protocol')!='tcp' or s is None or s.get('state')!='open': continue
 name=v.get('name','').lower() if v is not None else ''; tunnel=v.get('tunnel','').lower() if v is not None else ''
 if name in web or tunnel=='ssl' or p.get('portid') in usual: out.add(p.get('portid'))
print(','.join(sorted(out,key=int)))
PY
)"
    if [[ -n "$WEBPORTS" ]]; then
      echo "[2/4] Comprobaciones web en puertos identificados: $WEBPORTS"
      set +e
      nmap -v -n -Pn -sT -p "$WEBPORTS" -T3 --max-retries 1 --host-timeout 3m \
        --script-timeout 15s --stats-every 15s --script 'http-title,http-server-header,http-methods,ssl-cert' \
        -oN "$TMP/web_checks.txt" -oX "$TMP/web.xml" "$TARGET"
      PHASE2_RC=$?
      set -e
      if (( PHASE2_RC == 0 )) && [[ -s "$TMP/web.xml" ]] && xml_complete "$TMP/web.xml"; then PHASE2_STATUS=COMPLETADA; else PHASE2_STATUS=INCOMPLETA; fi
    else
      echo '[2/4] No se detectaron puertos web probables; fase no aplicable.'
      printf 'No se detectaron puertos web probables en los puertos TCP abiertos identificados.\n' > "$TMP/web_checks.txt"
      PHASE2_STATUS=NO_APLICA
    fi
    echo "[3/4] Comprobaciones NSE seleccionadas en puertos abiertos: $OPENPORTS"
    set +e
    nmap -v -n -Pn -sT -p "$OPENPORTS" -sV --version-light -T3 --max-retries 1 \
      --host-timeout 5m --script-timeout 15s --stats-every 15s --script 'safe and vuln and not tls-ticketbleed' \
      -oN "$TMP/nse_checks.txt" -oX "$TMP/nse.xml" "$TARGET"
    PHASE3_RC=$?
    set -e
    if (( PHASE3_RC == 0 )) && [[ -s "$TMP/nse.xml" ]] && xml_complete "$TMP/nse.xml"; then PHASE3_STATUS=COMPLETADA; else PHASE3_STATUS=INCOMPLETA; fi
    echo "[4/4] Evaluación independiente de cifrados TLS en puertos abiertos: $OPENPORTS"
    set +e
    nmap -v -n -Pn -sT -p "$OPENPORTS" -sV --version-light -T3 --max-retries 1 \
      --host-timeout 5m --script-timeout 30s --stats-every 15s --script ssl-enum-ciphers \
      -oN "$TMP/tls_checks.txt" -oX "$TMP/tls.xml" "$TARGET"
    PHASE4_RC=$?
    set -e
    if (( PHASE4_RC == 0 )) && [[ -s "$TMP/tls.xml" ]] && xml_complete "$TMP/tls.xml"; then PHASE4_STATUS=COMPLETADA; else PHASE4_STATUS=INCOMPLETA; fi
  fi
else
  PHASE2_STATUS=OMITIDA_POR_FASE1_INCOMPLETA
  PHASE3_STATUS=OMITIDA_POR_FASE1_INCOMPLETA; PHASE4_STATUS=OMITIDA_POR_FASE1_INCOMPLETA
fi

# Construye un informe HTML único con resúmenes y todas las salidas de texto incrustadas.
echo '[Final] Generando el informe HTML autocontenido...'
python3 - "$TMP" "$REPORT_TMP" "$TARGET" "$STAMP" "$PHASE1_STATUS" "$PHASE2_STATUS" "$PHASE3_STATUS" "$PHASE1_RC" "$PHASE2_RC" "$PHASE3_RC" "$PHASE4_STATUS" "$PHASE4_RC" "$REPORT" <<'PY'
import html, os, re, sys, time, xml.etree.ElementTree as ET
from pathlib import Path
work=Path(sys.argv[1]); report=Path(sys.argv[2]); target=sys.argv[3]; stamp=sys.argv[4]
phase1,phase2,phase3=sys.argv[5:8]; rc1,rc2,rc3=sys.argv[8:11]
phase4=sys.argv[11]; rc4=sys.argv[12]
final_report=Path(sys.argv[13])
def read(name):
 p=work/name
 return p.read_text(errors='replace') if p.exists() else 'No generado en esta ejecución.'
def esc(s): return html.escape(str(s))
ports=[]; scripts=[]; script_errors=[]; tls_scripts=[]; tls_errors=[]; cves=set()

def parse_xml(filename, include_ports=False):
 path=work/filename
 is_tls = filename == 'tls.xml'
 error_dest = tls_errors if is_tls else script_errors
 script_dest = tls_scripts if is_tls else scripts
 expected = {
  'scan.xml': phase1 in ('COMPLETADA','INCOMPLETA'),
  'web.xml': phase2 in ('COMPLETADA','INCOMPLETA'),
  'nse.xml': phase3 in ('COMPLETADA','INCOMPLETA'),
  'tls.xml': phase4 in ('COMPLETADA','INCOMPLETA'),
 }
 if not path.exists():
  if expected.get(filename, False):
   error_dest.append(('—','XML','El archivo XML esperado no fue generado.',filename))
  return
 try:
  root=ET.parse(path).getroot()
 except (ET.ParseError, OSError) as exc:
  error_dest.append(('—','XML',f'No se pudo procesar el XML: {exc}',filename))
  return
 for p in root.findall('.//port'):
  port=p.get('portid','?')
  if include_ports:
   st=p.find('state'); svc=p.find('service')
   if st is not None:
    name=svc.get('name','desconocido') if svc is not None else 'desconocido'
    product=svc.get('product','') if svc is not None else ''
    version=svc.get('version','') if svc is not None else ''
    extra=svc.get('extrainfo','') if svc is not None else ''
    ports.append((port,p.get('protocol','?'),st.get('state','desconocido'),name,' '.join(x for x in (product,version,extra) if x) or 'No identificada'))
  for sc in p.findall('script'):
   sid=sc.get('id','script')
   output=sc.get('output','')
   item=(port,sid,output,filename)
   if re.search(r'ERROR:|SCRIPT ENGINE:|failed to|not found',output,re.I):
    error_dest.append(item)
   else:
    script_dest.append(item)
   cves.update(x.upper() for x in re.findall(r'\bCVE-\d{4}-\d{4,}\b',output,re.I))

parse_xml('scan.xml',include_ports=True)
parse_xml('web.xml')
parse_xml('nse.xml')
parse_xml('tls.xml')

for name in ('scan.nmap','web_checks.txt','nse_checks.txt','tls_checks.txt'):
 cves.update(x.upper() for x in re.findall(r'\bCVE-\d{4}-\d{4,}\b',read(name),re.I))
port_rows=''.join('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in row)+'</tr>' for row in sorted(ports,key=lambda x:(x[1],int(x[0])))) or '<tr><td colspan="5">No hay resultados de puertos disponibles.</td></tr>'
cve_list=''.join('<li><a href="https://nvd.nist.gov/vuln/detail/'+esc(c)+'">'+esc(c)+'</a> — candidata; requiere verificar producto, versión, configuración y parches.</li>' for c in sorted(cves)) or '<li>No se extrajeron identificadores CVE de las salidas disponibles. Esto no demuestra ausencia de vulnerabilidades.</li>'
script_blocks=''.join('<h3>'+esc(sid)+' — puerto '+esc(port)+'</h3><p class="meta">Origen: '+esc(origin)+'</p><pre>'+esc(out)+'</pre>' for port,sid,out,origin in scripts) or '<p>No se encontraron resultados de scripts en los XML procesados.</p>'
error_blocks=''.join('<h3>'+esc(sid)+' — puerto '+esc(port)+'</h3><p class="meta">Origen: '+esc(origin)+'</p><pre>'+esc(out)+'</pre>' for port,sid,out,origin in script_errors) or '<p>No se detectaron errores de procesamiento XML o ejecución de scripts en los resultados estructurados.</p>'
tls_script_blocks=''.join('<h3>'+esc(sid)+' — puerto '+esc(port)+'</h3><p class="meta">Origen: '+esc(origin)+'</p><pre>'+esc(out)+'</pre>' for port,sid,out,origin in tls_scripts) or '<p>No se encontraron resultados de evaluación TLS en el XML procesado.</p>'
tls_error_blocks=''.join('<h3>'+esc(sid)+' — puerto '+esc(port)+'</h3><p class="meta">Origen: '+esc(origin)+'</p><pre>'+esc(out)+'</pre>' for port,sid,out,origin in tls_errors) or '<p>No se detectaron errores de procesamiento o ejecución en la evaluación TLS.</p>'
phases=[('Fase 1 — TCP',phase1,rc1),('Fase 2 — Web',phase2,rc2),('Fase 3 — NSE',phase3,rc3),('Fase 4 — TLS',phase4,rc4)]
phase_rows=''.join('<tr><td>'+esc(n)+'</td><td>'+esc(s)+'</td><td>'+esc(rc)+'</td></tr>' for n,s,rc in phases)
execution_incidents=[]
for n,s,rc in phases:
 if s == 'INCOMPLETA':
  detail = f'La fase terminó con código de salida Nmap {rc}.' if rc not in ('0','NA') else 'La fase figura incompleta pese a código Nmap 0; revisa el XML y los errores registrados.'
 elif s.startswith('OMITIDA'):
  detail = 'No se ejecutó porque la fase TCP inicial quedó incompleta.'
 elif s == 'NO_APLICA':
  detail = 'No aplicable en esta ejecución; no se detectaron condiciones necesarias para ejecutar esta comprobación.'
 elif s == 'NO_EJECUTADA':
  detail = 'La fase no llegó a ejecutarse.'
 else:
  detail = None
 if detail:
  execution_incidents.append((n,s,detail))
execution_incident_blocks=''.join('<tr><td>'+esc(n)+'</td><td>'+esc(s)+'</td><td>'+esc(detail)+'</td></tr>' for n,s,detail in execution_incidents) or '<tr><td colspan="3">No se registraron incidencias de ejecución.</td></tr>'
raw=[('Salida Nmap principal','scan.nmap'),('Comprobaciones web','web_checks.txt'),('Comprobaciones NSE','nse_checks.txt'),('Comprobaciones TLS','tls_checks.txt')]
raw_blocks=''.join('<details><summary>'+esc(title)+'</summary><pre>'+esc(read(fn))+'</pre></details>' for title,fn in raw)
warning='El alcance por defecto se limita a los 1.000 puertos TCP comunes; con --full-tcp se solicitan todos los puertos TCP. La identificación de producto/versión y las coincidencias CVE son indicios, no confirmación de vulnerabilidad. Una fase incompleta no permite concluir que los puertos no listados estén cerrados.'
content=f'''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>EDB-NEXUS DeepScan — {esc(target)}</title><style>body{{font:15px/1.5 system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#182230}}h1,h2{{line-height:1.2}}.warn{{border-left:5px solid #c58a00;background:#fff5d6;padding:1rem}}table{{border-collapse:collapse;width:100%;display:block;overflow-x:auto}}td,th{{border:1px solid #b9c1cc;padding:.5rem;text-align:left;vertical-align:top}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f5f7;padding:1rem;border-radius:6px}}summary{{cursor:pointer;font-weight:600;padding:.6rem 0}}.meta{{color:#4b5563}}</style></head><body><h1>EDB-NEXUS DeepScan</h1><p class="meta"><b>Objetivo:</b> {esc(target)}<br><b>Fecha:</b> {esc(stamp)}<br><b>Perfil:</b> Nmap -T3; reconocimiento de puertos y comprobaciones seleccionadas.</p><div class="warn"><b>Limitaciones y uso autorizado:</b> {esc(warning)}</div><h2>Resumen ejecutivo</h2><p>Puertos TCP registrados: <b>{len(ports)}</b>. Identificadores CVE extraídos: <b>{len(cves)}</b>. El número de entradas no equivale al número de vulnerabilidades confirmadas.</p><h2>Estado de las fases</h2><table><tr><th>Fase</th><th>Estado</th><th>Código de salida</th></tr>{phase_rows}</table><h2>Incidencias de ejecución</h2><table><tr><th>Fase</th><th>Estado</th><th>Detalle</th></tr>{execution_incident_blocks}</table><h2>Puertos y servicios</h2><table><tr><th>Puerto</th><th>Protocolo</th><th>Estado</th><th>Servicio</th><th>Producto/versión</th></tr>{port_rows}</table><h2>CVE candidatas extraídas</h2><ul>{cve_list}</ul><p>Para validar cada CVE, consulta la ficha de NVD y los avisos oficiales del fabricante. Esta versión no hace correlación exhaustiva con el inventario de paquetes ni confirma explotabilidad.</p><h2>Resultados estructurados de scripts</h2>{script_blocks}<h2>Errores de scripts y procesamiento</h2>{error_blocks}<h2>Resultados de evaluación TLS</h2>{tls_script_blocks}<h2>Errores de evaluación TLS</h2>{tls_error_blocks}<h2>Salidas completas de las fases</h2>{raw_blocks}<h2>Recomendaciones</h2><ul><li>Investiga servicios expuestos que no sean necesarios y restringe su acceso.</li><li>Confirma versiones y parches con documentación del fabricante.</li><li>Documenta evidencia y vuelve a probar después de aplicar correcciones.</li><li>Si una fase está incompleta, repite la evaluación solo tras revisar el alcance, la conectividad y los límites de tiempo.</li></ul><footer><p class="meta">Informe autocontenido generado por EDB-NEXUS DeepScan. Las salidas temporales se eliminan al finalizar.</p></footer></body></html>'''
report.write_text(content,encoding='utf-8')
os.link(report, final_report)
report.unlink()
# Terminal summary, same facts as report.
print('\n'+'='*60+'\nRESUMEN FINAL — EDB-NEXUS DeepScan\n'+'='*60)
print('Objetivo:',target)
for n,s,rc in phases: print(f'{n}: {s} (código Nmap: {rc})')
print('Puertos registrados:',len(ports))
if ports:
 for port,proto,state,service,version in sorted(ports,key=lambda x:(x[1],int(x[0]))):
  print(f'  {port}/{proto:<3} {state:<10} {service} {version}')
print('CVE candidatas extraídas:',len(cves))
for c in sorted(cves): print(' ',c)
print('Informe único:',final_report)
print('Nota: candidatas CVE y versiones detectadas requieren validación; no equivalen a vulnerabilidades confirmadas.')
if any(s not in ('COMPLETADA','NO_APLICA') for s in (phase1,phase2,phase3,phase4)):
 print('ADVERTENCIA: hubo fases incompletas u omitidas; revisa la sección de estado del informe.')
PY

if [[ "$PHASE1_STATUS" != 'COMPLETADA' || "$PHASE2_STATUS" == 'INCOMPLETA' || "$PHASE3_STATUS" == 'INCOMPLETA' || "$PHASE4_STATUS" == 'INCOMPLETA' ]]; then
  echo 'Ejecución finalizada con una o más fases incompletas. Revisa el informe.'
else
  echo 'Ejecución finalizada. Informe único generado correctamente.'
fi
