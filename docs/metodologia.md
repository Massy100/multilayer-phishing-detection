
# Metodología Experimental

## Información general

- Proyecto: Protocolo multicapa de verificación de comunicaciones.
- Autora: Ana Massielle Coti Rodas.
- Institución: Planeta Virtual 502.
- Versión: 1.0.
- Estado: Pendiente de validación previa a las pruebas.

## 1. Diseño de la investigación

La investigación tendrá un enfoque aplicado, cuantitativo
y exploratorio.

Se utilizará un diseño experimental pre-post pareado,
comparando la capacidad de clasificación de la evaluadora
antes y después de aplicar el protocolo multicapa.

## 2. Variables de investigación

### Variable independiente

Aplicación del protocolo multicapa v1.0.

### Variables dependientes

- Sensibilidad.
- Especificidad.
- Tasa de falsos positivos.
- Tiempo de clasificación.
- Nivel de sospecha.

### Variables controladas

- Tamaño del corpus.
- Condiciones de evaluación.
- Evidencias disponibles.
- Calidad de los audios.
- Criterios de puntuación.
- Herramientas y versiones empleadas.

## 3. Composición del corpus

| Clase | Modalidad | Cantidad |
|---|---|---:|
| Correos legítimos | Correo | 20 |
| Correos de phishing simulados | Correo | 20 |
| Audios auténticos | Audio | 20 |
| Audios con voces clonadas | Audio | 20 |
| Total | Ambas modalidades | 80 |

La clase de voces clonadas estará compuesta por:

- 10 audios con contenido benigno.
- 10 audios con solicitudes maliciosas simuladas.

Los audios auténticos tendrán contenidos comparables.
La etiqueta positiva acústica corresponderá a una voz
clonada, independientemente de su contenido.

## 4. Construcción del corpus de correo

Se utilizarán exclusivamente cuentas autorizadas y un
dominio de pruebas propio.

Los mensajes se enviarán dentro de un entorno controlado,
con autenticación SPF, DKIM y DMARC configurada.

Cada muestra dispondrá de:

- Archivo EML original.
- Identificador de muestra.
- Evidencias de autenticación.
- Cabeceras relevantes.
- Evidencias DNS fechadas.
- Etiqueta real bajo custodia independiente.

Los originales se conservarán bajo acceso restringido.

El repositorio contendrá únicamente muestras y evidencias
anonimizadas que hayan sido revisadas previamente.

Las firmas DKIM se verificarán sobre los archivos originales,
puesto que la anonimización puede invalidar dichas firmas.

No se utilizarán enlaces de captación de credenciales,
adjuntos dañinos ni destinatarios ajenos al laboratorio.

## 5. Construcción del corpus acústico

Las grabaciones utilizarán exclusivamente la voz de la
estudiante con consentimiento informado.

Se documentarán los siguientes elementos:

- Herramienta de generación.
- Versión de la herramienta.
- Duración de la muestra.
- Parámetros de procesamiento.
- Formato de audio.

Los audios originales y clonados serán procesados bajo
condiciones equivalentes:

- Canal mono.
- Frecuencia de muestreo de 8 kHz.
- Codificación telefónica G.711.
- Ruido ambiental controlado.

Se conservarán las versiones originales y degradadas.
Las pruebas principales emplearán las versiones degradadas.

## 6. Evaluación ciega

Una persona coordinadora independiente realizará:

1. Selección definitiva de las muestras.
2. Asignación de identificadores aleatorios.
3. Registro privado de las etiquetas originales.
4. Aleatorización del orden de presentación.
5. Recodificación de las muestras entre F2 y F3.
6. Custodia de la correspondencia entre identificadores.

Los nombres de archivo y metadatos presentados a la
evaluadora no deberán revelar la clase real.

Las etiquetas y equivalencias entre fases permanecerán
ocultas hasta finalizar ambas evaluaciones.

Se procurará la participación de dos evaluadores
adicionales sobre una submuestra de 20 casos,
distribuidos equitativamente entre las cuatro clases.

## 7. Fases de ejecución

### F0 - Preparación

- Definición del protocolo.
- Definición de la metodología.
- Preparación de formatos de registro.
- Selección de herramientas.
- Validación de condiciones experimentales.

### F1 - Construcción del corpus

- Preparación de correos.
- Verificación de cabeceras.
- Preparación de audios.
- Degradación telefónica.
- Codificación independiente.

Meta: completar el corpus al día 7.

### F2 - Evaluación inicial

La evaluadora clasificará las comunicaciones mediante
criterio intuitivo, sin aplicar la rúbrica multicapa.

Se registrará:

- Identificador de muestra.
- Modalidad.
- Nivel de sospecha intuitivo.
- Tiempo de clasificación.
- Observaciones.

Meta: completar la línea base al día 10.

### Periodo de separación

Transcurrirán al menos cuatro días entre F2 y F3.

No se proporcionarán las respuestas correctas, métricas
ni etiquetas durante dicho periodo.

### F3 - Evaluación con protocolo

Se aplicará el protocolo multicapa v1.0 utilizando las
mismas muestras con identificadores y orden diferentes.

Se registrará:

- Identificador de muestra.
- Puntuación por criterio.
- Puntuación por capa.
- Puntuación global.
- Nivel de sospecha.
- Tiempo de clasificación.
- Observaciones.

Ambas evaluaciones dispondrán de evidencias equivalentes.

El tiempo se medirá desde la apertura de la muestra
hasta el registro de la clasificación inicial.

### F4 - Análisis estadístico

Tras finalizar ambas evaluaciones, la persona coordinadora
entregará las etiquetas y la equivalencia entre fases.

Se calcularán las matrices de confusión y las métricas
correspondientes a cada modalidad y fase.

### F5 - Documentación final

- Informe académico.
- Repositorio de código.
- Evidencias experimentales.
- Resultados gráficos.
- Procedimiento operativo de verificación.
- Resumen ejecutivo.

## 8. Métricas de evaluación

### Matriz de confusión

- VP: Verdaderos positivos.
- VN: Verdaderos negativos.
- FP: Falsos positivos.
- FN: Falsos negativos.

### Sensibilidad

Sensibilidad = VP / (VP + FN)

### Especificidad

Especificidad = VN / (VN + FP)

### Tasa de falsos positivos

FPR = FP / (FP + VN)

### Tiempo medio

Tiempo medio = suma de tiempos / número de evaluaciones

### Intervalos de confianza

Se calcularán intervalos de confianza del 95 %
mediante el método de Wilson para las métricas
proporcionales.

Los cambios entre fases se expresarán en puntos
porcentuales y mediante comparaciones pareadas.

Cuando proceda, se utilizará la prueba exacta de McNemar.

Para los tiempos se empleará remuestreo de diferencias
pareadas entre las fases.

## 9. Criterio de clasificación binaria

- Nivel bajo: clasificación negativa.
- Nivel intermedio: clasificación positiva.
- Nivel alto: clasificación positiva.

El nivel intermedio se considera positivo porque
requiere retención y verificación adicional.

También se reportarán los tres niveles por separado.

## 10. Limitaciones

- Tamaño exploratorio del corpus.
- Posible reconocimiento de muestras entre fases.
- Familiaridad de la evaluadora con su propia voz.
- Subjetividad de algunos criterios.
- Diferencias entre audio simulado y telefonía real.
- Disponibilidad de evaluadores independientes.
- Conocimiento previo del protocolo por su autora.

Los resultados no deberán generalizarse a todos los
entornos de producción ni interpretarse como evidencia
de causalidad exclusiva del protocolo.

## 11. Prioridad de ejecución

La modalidad de correo electrónico tendrá prioridad.

Si el tiempo disponible resulta insuficiente, se
completarán las dos fases de evaluación del correo
y su análisis estadístico antes de dedicar recursos
adicionales a la modalidad acústica.

## 12. Control experimental

Antes de iniciar las pruebas se deberán validar:

- El protocolo y sus umbrales.
- La metodología experimental.
- La integridad y composición del corpus.
- La disponibilidad de evidencias técnicas.
- La custodia independiente de las etiquetas.
- La autorización docente.

Cualquier prueba piloto deberá emplear muestras
distintas de las 80 muestras experimentales.

Los resultados del piloto no se incorporarán al
análisis principal.
