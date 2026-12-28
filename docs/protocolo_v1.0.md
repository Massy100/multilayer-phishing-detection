
# Protocolo Multicapa de Verificación de Comunicaciones

## Información general

- Versión: 1.0
- Estado: Pendiente de validación previa a las pruebas.
- Autora: Ana Massielle Coti Rodas
- Institución: Planeta Virtual 502

## 1. Objetivo

Establecer un procedimiento sistemático, reproducible y medible
para detectar comunicaciones potencialmente fraudulentas,
incluyendo correos de phishing generados mediante inteligencia
artificial y audios con voces clonadas.

## 2. Alcance

El protocolo contempla dos modalidades:

- Análisis de correo electrónico.
- Análisis de comunicaciones acústicas.

Todas las pruebas se realizarán en entornos controlados,
utilizando muestras propias o sintéticas y cuentas autorizadas.

## 3. Escala de puntuación

| Valor | Interpretación |
|---|---|
| 0 | Sin indicios de sospecha. |
| 1 | Señal débil de sospecha. |
| 2 | Indicio concreto, pero no concluyente. |
| 3 | Señal crítica verificable. |
| N/A | Criterio no aplicable. |

La ausencia de evidencia imprescindible para verificar un
criterio se clasificará con una puntuación de 2.

## 4. Capas de verificación

### 4.1. Capa técnica (T)

Aplicable a correos electrónicos.

| ID | Criterio |
|---|---|
| T01 | Validación SPF. |
| T02 | Validación DKIM. |
| T03 | Validación DMARC y alineación de dominios. |
| T04 | Coherencia entre remitente y Reply-To. |
| T05 | Coherencia de dominios y enlaces visibles. |

Reglas de puntuación:

- 0: Evidencia verificable y coherente.
- 1: Variación menor que no demuestra suplantación.
- 2: Fallo de autenticación aislado, inconsistencia
     significativa o evidencia imprescindible no disponible.
- 3: Suplantación o inconsistencia crítica corroborada
     mediante evidencia independiente.

Una autenticación correcta no garantiza que el contenido
del correo sea legítimo.

No se abrirán enlaces ni archivos adjuntos sospechosos.

### 4.2. Capa lingüística (L)

Aplicable a correo electrónico y audio.

| ID | Criterio |
|---|---|
| L01 | Urgencia injustificada. |
| L02 | Presión psicológica o amenazas. |
| L03 | Solicitudes inusuales o sensibles. |
| L04 | Uso de autoridad no verificable. |
| L05 | Inconsistencias en el lenguaje. |

Reglas de puntuación:

- 0: Lenguaje y solicitudes coherentes.
- 1: Indicio débil, como un saludo genérico o urgencia aislada.
- 2: Presión injustificada, contradicciones o solicitudes
     sensibles que requieren confirmación.
- 3: Solicitud de credenciales, códigos de seguridad u otra
     acción crítica sin autorización verificable.

### 4.3. Capa contextual (C)

Aplicable a correo electrónico y audio.

| ID | Criterio |
|---|---|
| C01 | Comunicación esperada o inesperada. |
| C02 | Uso de canales habituales. |
| C03 | Coherencia con el contexto de la solicitud. |
| C04 | Verificación independiente de identidad. |

Reglas de puntuación:

- 0: Contexto e identidad coherentes.
- 1: Desviación menor respecto a una comunicación habitual.
- 2: Contexto contradictorio o imposibilidad de realizar
     una verificación necesaria.
- 3: Contradicción crítica o suplantación corroborada
     mediante un canal independiente.

### 4.4. Capa acústica (A)

Aplicable exclusivamente a audios.

| ID | Criterio |
|---|---|
| A01 | Naturalidad de la prosodia. |
| A02 | Coherencia de pausas y respiración. |
| A03 | Presencia de artefactos acústicos. |
| A04 | Consistencia con la voz de referencia. |
| A05 | Anomalías temporales o discontinuidades. |

Reglas de puntuación:

- 0: Sin anomalías relevantes.
- 1: Anomalía aislada que puede explicarse por ruido
     o compresión telefónica.
- 2: Anomalías repetidas o diferencias relevantes
     respecto a una referencia autorizada.
- 3: Señales críticas corroboradas mediante evidencia
     acústica independiente de posible manipulación.

No se considerará que una voz es auténtica únicamente
por la ausencia de artefactos acústicos.

## 5. Regla de fusión

La puntuación de cada capa será el máximo valor obtenido
entre sus criterios aplicables.

La puntuación global será el máximo valor obtenido
entre las capas aplicables a la modalidad analizada.

Los criterios N/A no participarán en el cálculo.

### Correo electrónico

Puntuación global = max(T, L, C)

### Audio

Puntuación global = max(L, C, A)

## 6. Clasificación y decisión

| Puntuación global | Nivel | Accion |
|---|---|---|
| 0-1 | Bajo | Aceptar conforme al protocolo. |
| 2 | Intermedio | Retener y verificar. |
| 3 | Alto | Detener y escalar. |

En los niveles intermedio y alto no deberá ejecutarse
la solicitud hasta confirmar su legitimidad.

## 7. Evaluación experimental

### Fase F2: Línea base

- Evaluación mediante criterio intuitivo.
- Sin aplicación de la rúbrica multicapa.
- Registro de clasificación y tiempo.
- Etiquetas originales ocultas.

### Fase F3: Evaluación con protocolo

- Separación mínima de cuatro días respecto a F2.
- Recodificación y aleatorización de las muestras.
- Aplicación completa de las capas correspondientes.
- Registro de puntuaciones y decisión.
- Etiquetas originales ocultas.

Ambas fases dispondrán de evidencias de entrada equivalentes.

El tiempo se medirá desde la apertura de la muestra
hasta el registro de la clasificación inicial.

## 8. Criterios estadísticos

Para el análisis binario:

- Nivel bajo: clasificación negativa.
- Nivel intermedio o alto: clasificación positiva.

La clase positiva real corresponde al phishing en correo
electrónico y a las voces clonadas en audio.

Se calcularán:

- Sensibilidad.
- Especificidad.
- Tasa de falsos positivos.
- Tiempo medio de clasificación.
- Intervalos de confianza del 95 %.

Los resultados también se presentarán separando los
tres niveles de sospecha.

## 9. Control de versiones

Los criterios y umbrales serán validados y fijados antes
de iniciar la evaluación experimental.

No se modificarán después de conocer las etiquetas o
los resultados de las pruebas.

Cualquier modificación posterior deberá documentarse
como una nueva versión del protocolo y no alterará
los resultados de la evaluación principal.
