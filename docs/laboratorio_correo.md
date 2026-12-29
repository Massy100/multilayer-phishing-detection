# Laboratorio de autenticación de correo electrónico

## Infraestructura

- Registrador DNS: NameSilo.
- Dominio experimental: lab.visal.ink.
- Proveedor de correo: Zoho Mail.
- Receptor de referencia: Gmail.
- Analizador: Python.

## Configuración DNS

| Tipo | Host | Valor | Prioridad |
|---|---|---|---|
| MX | lab | mx.zoho.com | 10 |
| MX | lab | mx2.zoho.com | 20 |
| MX | lab | mx3.zoho.com | 50 |
| TXT | lab | v=spf1 include:zohomail.com ~all | N/A |
| TXT | zmail._domainkey.lab | Clave pública DKIM | N/A |
| TXT | _dmarc.lab | v=DMARC1; p=none; adkim=r; aspf=r | N/A |

## Pruebas piloto

| Piloto | Tipo | SPF | DKIM | DMARC |
|---|---|---|---|---|
| 001 | Legítimo externo | PASS | PASS | NONE |
| 002 | Phishing simulado | No evaluado | PASS | PASS |
| 003 | Legítimo del laboratorio | PASS | PASS | PASS |

Los resultados corresponden al analizador desarrollado.

## Hallazgos

- La infraestructura permite generar correos reales
  con cabeceras verificables.
- Un correo que supera los mecanismos de autenticación
  puede contener solicitudes sospechosas.
- La autenticación técnica no determina por sí sola
  la legitimidad del contenido.
- Es necesario complementar el análisis técnico con
  criterios lingüísticos y contextuales.

## Limitaciones

- El valor HELO se infiere de las cabeceras del receptor.
- DMARC se encuentra en modo de monitoreo (p=none).
- Las pruebas piloto no forman parte del corpus definitivo
  ni se incluyen en las métricas experimentales.

## Privacidad

Las evidencias originales y reportes completos se
conservan en el directorio privado, excluido de Git.