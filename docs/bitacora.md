
## 2026-12-27 - Protocol definition

- Se definieron las cuatro capas de verificacion.
- Se establecieron los criterios de evaluacion.
- Se definio la escala de puntuacion de 0 a 3.
- Se establecio la regla de fusion y clasificacion.
- Se documento el protocolo v1.0.
- Queda pendiente su validacion antes de las pruebas.


## 2026-12-27 - Experimental methodology

- Se documento la metodologia experimental.
- Se definieron las variables de investigacion.
- Se establecio la composicion del corpus.
- Se definieron las condiciones de evaluacion ciega.
- Se documentaron las fases F0 a F5.
- Se establecieron las metricas estadisticas.
- Se documentaron las limitaciones de la investigacion.


## 2026-12-27 - Evaluation data schemas

- Se crearon cuatro plantillas CSV.
- Se documento el diccionario de datos.
- Se definieron los campos de evaluacion F2 y F3.
- Se establecieron las convenciones de registro.
- Se definio la correspondencia privada de etiquetas.
- Se protegieron los registros experimentales mediante gitignore.


## 2026-12-27 - SPF Validator

- Se implemento el modulo SPF.
- Se integro PySPF para evaluar politicas DNS.
- Se definieron los estados de autenticacion.
- Se implemento el control de evidencias faltantes.
- Se agregaron siete pruebas unitarias.
- Queda pendiente la validacion con correos reales del laboratorio.

## Implementación del validador DKIM

- Desarrollo del módulo de verificación criptográfica DKIM.
- Consulta de claves públicas mediante registros DNS TXT.
- Identificación de dominios, selectores y algoritmos.
- Generación de reportes estructurados en formato JSON.
- Pruebas locales con claves RSA de 2048 bits.
- Verificación de mensajes firmados y modificados.
- Manejo de firmas ausentes y errores de DNS.
- Cinco pruebas DKIM ejecutadas satisfactoriamente.
- Validación con correos reales pendiente de la configuración
  del proveedor de correo del laboratorio.

## 28/12/2026 - Implementación del validador DMARC

- Implementación del módulo de evaluación DMARC.
- Consulta de políticas mediante registros DNS TXT.
- Evaluación de alineación SPF y DKIM.
- Soporte de alineación estricta y relajada.
- Búsqueda de políticas en la jerarquía DNS.
- Manejo de evidencia insuficiente y errores DNS.
- Referencia técnica: RFC 9989.
- Once pruebas unitarias DMARC aprobadas.
- Veintiocho pruebas acumuladas aprobadas.
- Validación con correos reales pendiente.

## 28/12/2026 - Integración de la capa técnica

- Creación del analizador unificado de correo electrónico.
- Integración de extracción de cabeceras, SPF, DKIM y DMARC.
- Asociación de resultados mediante SHA-256.
- Manejo de evidencia SMTP externa.
- Generación de reportes unificados en JSON.
- Prevención del uso automático de cabeceras de autenticación
  no verificadas.
- Siete pruebas de integración aprobadas.
- Treinta y cinco pruebas acumuladas aprobadas.
- Validación de laboratorio con correos reales pendiente.

## 28/12/2026 - Prueba piloto con correo real

- Extracción exitosa de cabeceras reales.
- Reevaluación SPF: PASS.
- Verificación criptográfica DKIM: PASS.
- Resultado DMARC: NONE.
- Consulta independiente de registros DNS.
- Documentación de la discrepancia DMARC con Gmail.
- Registro de las limitaciones de la evidencia SMTP.
- Conservación privada de las evidencias originales.
- Finalización del piloto preliminar.

