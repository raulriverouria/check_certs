# CHANGELOG

[English version](CHANGELOG-EN.md)

Histórico de modificaciones y evolutivos de `check_certs.py`. Los cambios se
agrupan por versión; dentro de cada versión por tipo (`Añadido`, `Modificado`,
`Corregido`) y en orden cronológico. Formato inspirado en
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [1.12.0] - 2026-12-31

Según la declaración conjunta de EE. UU. del 30/12/2026 y el calendario de
transición de NIST.

### Añadido
- Fallo «Intercambio RSA»: servidores que aceptan el intercambio de claves RSA en
  TLS 1.2, también con AES-256-GCM (antes se daban por correctos).
- Fallo «DSA» (DHE-DSS) y fallo «Grupo DHE»: parámetros de menos de 2048 bits o
  los grupos IKE 22 a 24 de RFC 5114. Las firmas DSA en la cadena también fallan.
- Aviso «Vigencia NIST»: certificado P-256 o Ed25519 que caduca en 2028 o después.
- Aviso «Clave de host elíptica» en SSH (Ed25519 y P-256).
- `checks.notifyUrgent` (desactivado por defecto): notifica DSA y grupos
  Diffie-Hellman obsoletos.

### Modificado
- P-256 y Ed25519 dejan de describirse como «sólidas»: se indica que están
  obsoletas, y **desde el 01/01/2028 pasan automáticamente a fallo**.
- El aviso «Grupos clásicos» explica la situación de cada grupo.
- En SSH, ofrecer solo `sntrup*` se distingue de ofrecer ML-KEM.
- La columna «PQC (NSA)» pasa a llamarse «PQC (NSA/NIST)».

### Corregido
- Los certificados SLH-DSA se marcaban como «insuficientes».

## [1.11.0] - 2026-12-27

### Añadido
- Fallo «Cifrados rotos»: servidores que aceptan NULL, exportación, RC4, DES,
  3DES o anónimos, aunque además ofrezcan cifrados buenos.
- Fallo «Terrapin» (CVE-2023-48795) en SSH.
- Avisos sobre el certificado (informativos): nombre que no coincide, cadena que
  no se puede validar y CA que caduca antes que el certificado.
- `notify.errors` (desactivado por defecto): notifica los sitios que no se han
  podido comprobar.
- `notify.summary` (desactivado por defecto): resumen al final de cada ejecución.
- `sites[].port` también en `web`, `smtp` e `imap`, y campo de puerto en la web.
- `parallel` (4 por defecto): varios servidores a la vez, salvo los que comparten
  dirección IP.
- Pruebas en `tests/`.

### Modificado
- Los cifrados TLS 1.2 se sondean con un ClientHello propio: no dependen del
  OpenSSL local ni fallan si el servidor exige certificado de cliente.
- El cambio de Chrome ya no se aplica a las CA privadas (las instaladas a mano y las
  propias de `checks.caFile`).
- `checks.caFile` se suma siempre a las raíces del sistema.
- El informe se escribe de forma atómica.
- `config.json` activa `checks.notifyChrome`.

### Corregido
- «Solo acepta AES-256-GCM» podía salir sin haber podido comprobarlo.
- Los servidores que solo admiten TLS 1.0/1.1 salían como ERROR, sin caducidad.
- Una alerta TLS sin cierre agotaba el timeout; una de nivel «warning» se tomaba
  por un rechazo.
- No se envía SNI con direcciones IP; la web admite IPv6 entre corchetes.
- SSH: el cifrado o MAC `none` y los intercambios `gss-*-sha1-*` no eran fallo.
- Las entradas de `sites` mal escritas se ignoraban sin avisar.
- `notify.days: null` y `timeout` 0 o negativo.
- Un comando de notificación colgado bloqueaba la ejecución (ahora, 60 s).
- La web llamaba «aviso» al umbral crítico.

## [1.10.0] - 2026-12-08

### Añadido
- Botón «Parar» en la web: detiene el análisis en curso también en el servidor.
- Capturas del informe y de la web en el README.
- Ejemplos de proxy inverso (NGINX y Apache) y advertencia de seguridad.

### Modificado
- `config.json` usa servidores públicos reales.

### Corregido
- El timeout de conexión se aplicaba a cada dirección IP: un puerto sin respuesta
  en un nombre con 5 IP costaba 50 s. Ahora es el máximo por puerto.

## [1.9.2] - 2026-12-08

### Modificado
- En `smtp`/`imap` ya no se hacen las comprobaciones de Chrome (cadena, clave y
  aviso por falta del híbrido): Chrome solo se usa para web.
- Web, informe y consola ya no muestran Chrome en `smtp`, `imap` y `ssh`; en la
  vista de fichas del informe tampoco salen la caducidad ni los días restantes de `ssh`.

## [1.9.1] - 2026-12-05

### Añadido
- `README-EN.md` y `CHANGELOG-EN.md`, en inglés.
- Licencia MIT (`LICENSE`).

### Modificado
- `config.json` y los ejemplos de la documentación usan nombres de host
  genéricos; `.gitignore` excluye además el informe generado.

## [1.9.0] - 2026-12-05

### Modificado
- El análisis funciona desde Python 3.10 (antes 3.15): los sondeos TLS 1.3 usan
  un ClientHello propio, que no depende del OpenSSL local, y la cadena se lee
  también en 3.10-3.12.

### Corregido
- En Linux no se localizaba el fichero de raíces de confianza preferido.

## [1.8.0] - 2026-12-05

### Añadido
- Sitios de tipo `ssh` (campo opcional `port`, 22 por defecto): comprobación de
  que solo se admite autenticación por clave pública (CRÍTICO y notificación si
  se admite contraseña) y análisis de algoritmos post-cuánticos y obsoletos.
- Campos `sites[].user` y `checks.sshUser`.
- La etiqueta de la columna «PQC (NSA)» despliega y pliega «Ver análisis».
- Con «Ver análisis» abierto, las celdas de la fila se alinean arriba.
- Aspa para cerrar el análisis en la columna «PQC (NSA)», bajo la etiqueta;
  roja al señalarla o enfocarla.
- Claves sólidas no CNSA (RSA 2048, ECDSA P-256, EdDSA) y firmas SHA-256 pasan
  de fallo a aviso; son fallo las claves insuficientes y las firmas MD5/SHA-1.
- En SSH, ofrecer HMAC-SHA1 junto a alternativas mejores es aviso, no fallo.

### Modificado
- Severidad: ofrecer además algoritmos clásicos sólidos (grupos, cifrados) pasa
  de fallo a aviso. Se añade como fallo no elegir PQC o AES-256-GCM ante un
  cliente que los prefiere. «Grupos débiles» pasa a llamarse «Grupos clásicos».
- La columna «Caducidad» vuelve a llamarse «Estado».

## [1.7.0] - 2026-12-05

### Añadido
- Parámetro opcional `-o`/`--output` para redefinir el fichero HTML de salida
  del config; si se indica, el campo `output` deja de ser obligatorio.

## [1.6.0] - 2026-12-05

### Añadido
- Detección de certificados afectados por el cambio de Chrome del 15/03/2027
  (CA con clave ECDSA P-256 en la cadena).
- Comprobación de las recomendaciones de la NSA (PP-26-4956) verificables desde
  fuera: versiones TLS, intercambio de claves PQC, grupos débiles, cifrados,
  claves y firmas de la cadena.
- Columnas «Chrome» y «PQC (NSA)» con detalle desplegable, dos chips resumen y
  datos equivalentes en consola.
- Bloque opcional `checks` en el config y parámetro `--no-checks`.

### Modificado
- La columna «Estado» pasa a llamarse «Caducidad»; el informe es más ancho y la
  vista de fichas se activa por debajo de 820 px.

### Corregido
- La lectura de la caducidad ofrece también los grupos ML-KEM-1024, para no
  fallar con servidores que solo admitan CNSA 2.0.

## [1.5.1] - 2026-11-26

### Modificado
- El interruptor del pie ya no muestra el rótulo «Tema oscuro»/«Tema claro»:
  lleva un icono de **sol** a la izquierda (tema claro) y una **luna** a la
  derecha (tema oscuro), SVG embebido con `currentColor`; el icono del lado
  activo se resalta y el otro queda atenuado.

## [1.5.0] - 2026-11-26

### Añadido
- Interruptor **claro/oscuro** en el pie del informe, en la misma línea que la
  fecha de la última comprobación. Por defecto la página se pinta con el tema
  activo del sistema (`prefers-color-scheme`) y reacciona en vivo a sus cambios;
  al elegir manualmente un tema distinto se fija ese modo aunque el sistema
  cambie después, y si se vuelve a elegir el modo activo del sistema se retoma
  el seguimiento automático. Implementado con un `<input type="checkbox">`
  visualmente integrado, un script mínimo sin dependencias y variables CSS
  (`--switch`, `--switch-on`, `--switch-thumb`) para los colores del control.

## [1.4.0] - 2026-11-26

### Modificado
- El informe HTML se adapta al tema **claro u oscuro** del sistema del navegador
  con el que se visualiza, vía `color-scheme` y `@media (prefers-color-scheme:
  dark)`. Toda la paleta está definida en variables CSS (`:root` para el tema
  claro, con la apariencia anterior; bloque oscuro con fondos y tonos
  equivalentes para fondo, tarjetas, tabla, chips, etiquetas de tipo y estados).
  Los colores fijos de los chips de resumen y del texto de las etiquetas de
  estado pasan también a variables CSS.

## [1.3.0] - 2026-11-15

### Modificado
- Orden del informe: dentro de cada grupo de color (rojo, naranja, verde) los
  sitios se ordenan ahora **por fecha de caducidad** (primero los que caducan
  antes), con desempate alfabético por nombre de site. Los errores siguen al
  final del informe. Antes se ordenaba por días restantes dentro del grupo.

## [1.2.0] - 2026-11-15

### Modificado
- Todas las fechas del informe (caducidad de cada certificado y «Última
  comprobación») se muestran en la **hora local** del sistema junto con su
  diferencia respecto a UTC, por ejemplo `19/12/2026 09:07 (UTC+01:00)`.
  Antes se mostraban en UTC. El cálculo de días restantes sigue haciéndose
  internamente en UTC (correcto para comparar contra caducidades en UTC).

## [1.1.0] - 2026-11-15

### Añadido
- Estado **ERROR** (gris) para los servidores inaccesibles (DNS, timeout,
  handshake TLS fallido) o con tipo desconocido: aparece como fila distinta en
  el informe sin bloquear la generación del mismo.
- Fila de resumen final en consola con el recuento por estado.
- Código de salida 1 cuando falla alguna ejecución del comando de notificación.

### Modificado
- Reordenación visual y lógica del informe tras las pruebas de interfaz.

## [1.0.0] - 2026-11-15

Primera versión funcional.

### Añadido
- Lectura del fichero de configuración JSON (parámetro `-c`) con validación de
  campos obligatorios (`output`, `sites`) y valores por defecto razonables.
- Conexión a servidores por tipo con reintento en varios puertos:
  - `web`: 443 (TLS directo).
  - `smtp`: 465 (SMTPS) → 587 (EHLO + STARTTLS) → 25 (STARTTLS).
  - `imap`: 993 (IMAPS) → 143 (handshake STARTTLS propio del protocolo IMAP).
- Extracción de la fecha de caducidad (`notAfter`) del certificado vía
  handshake TLS (sin validar cadena ni hostname, admite certificados
  autofirmados o vencidos).
- Generación de un informe HTML autónomo y responsivo en el campo `output`:
  chips resumen por estado, tabla con sitio/puerto/tipo/fecha/días/estado,
  fechas y estado con código de colores, ordenado por urgencia.
- Semáforo de colores según `notify.days` (D): rojo ≤ D (incluye «caduca hoy»
  y certificados ya caducados), naranja ≤ D×3, verde el resto.
- Notificaciones: ejecución del `notify.command` con `paramColor`/`colorKO` y
  `paramMessage`/mensaje de alerta entre comillas simples, con `shlex.quote`
  (seguro ante espacios y comillas) y aviso único por sitio y ejecución.
- Parámetros opcionales: `-t/--timeout` (segundos) y `-q/--quiet`.
