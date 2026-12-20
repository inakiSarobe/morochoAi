"""reporting — Informes exportables de morocho (campaña/engagement: hallazgos + recibos que los prueban).

  collect.py : collect_report() junta los datos del engagement YA LIMPIOS (de-tokenizados + secretos
               redactados) en un dict de contrato fijo (lo sirve GET /api/report?format=json).
  render.py  : render_html() arma con ese dict un HTML autocontenido, sin scripts, listo para imprimir a PDF.
  demo.py    : informe de ejemplo con datos de relleno sobre una DB temporal (para revisar el diseño).
"""
