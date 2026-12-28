# Prueba piloto de autenticación de correo electrónico

## Fecha

28 de diciembre de 2026.

## Objetivo

Comprobar el funcionamiento integrado de los módulos de
extracción de cabeceras, SPF, DKIM y DMARC mediante un
correo electrónico real enviado y recibido en cuentas
autorizadas para el experimento.

## Identificación de la muestra

- Código: PILOT-EMAIL-001.
- Modalidad: correo electrónico.
- Tipo: correo legítimo.
- Entorno: servicios reales de correo electrónico.
- Muestra excluida del corpus experimental definitivo.

## Resultados

| Mecanismo | Gmail | Analizador desarrollado |
|---|---|---|
| SPF | PASS | PASS |
| DKIM | PASS | PASS |
| DMARC | FAIL | NONE |

## Verificación DNS

Se realizaron consultas TXT para identificar los registros
SPF y DMARC del dominio remitente.

Las consultas DMARC del dominio y sus dominios superiores
devolvieron respuestas NXDOMAIN.

El analizador no encontró una política DMARC aplicable.

## Hallazgos

1. El analizador extrajo las cabeceras de un correo real.
2. La reevaluación SPF produjo un resultado PASS.
3. La firma DKIM fue verificada criptográficamente.
4. Se identificó una diferencia entre el resultado DMARC
   mostrado por Gmail y el obtenido por el analizador.
5. La ausencia de una política DMARC no demuestra que
   un mensaje sea phishing.

## Limitaciones

La evidencia SMTP fue obtenida de las cabeceras originales
del receptor. El valor HELO fue inferido de la cabecera
Received y no de un registro directo de la sesión SMTP.

La reevaluación utiliza los registros DNS disponibles al
momento del análisis.

La causa exacta de la discrepancia DMARC con Gmail no
ha sido determinada.

Este piloto no constituye una medición de eficacia del
protocolo multicapa.

## Protección de datos

Los archivos EML originales, reportes completos, registros
SMTP y capturas sin anonimizar se mantienen fuera del
repositorio público.

## Conclusión

La primera versión del analizador técnico permite procesar
correos reales y realizar verificaciones independientes
de autenticación.

Se considera completada la prueba piloto preliminar,
quedando pendiente la validación experimental mediante
el dominio propio del laboratorio.