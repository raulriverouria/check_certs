# check_certs.py · Comprobador de certificados SSL/TLS y servidores SSH

[English version](README-EN.md)

Script en Python 3 (solo biblioteca estándar, sin dependencias externas) que:

1. Lee un fichero de configuración JSON (parámetro `-c`) con una lista de sitios y
   el tipo de servidor de cada uno (`web`, `smtp`, `imap` o `ssh`).
2. Se conecta a cada servidor, recupera su certificado SSL/TLS y calcula los días
   que restan hasta su caducidad.
3. Genera una página HTML elegante y responsiva con el estado de todos los sitios.
4. Envía una notificación (ejecutando el comando configurado) por cada certificado
   que esté próximo a caducar.
5. Informa de si Chrome dejará de confiar en el certificado (solo sitios `web`) y de si el servidor
   sigue las recomendaciones post-cuánticas de la NSA y NIST.
6. Avisa de [problemas del certificado](#problemas-del-certificado) que la fecha no refleja: otro nombre,
   cadena no válida o una CA que caduca antes.

Se usa desde la línea de órdenes, que genera un [informe HTML](#informe-html-output), o desde una
[interfaz web](#interfaz-web-interactiva-docker) para comprobar un servidor al momento.

## Uso

```bash
python3 check_certs.py -c config.json [-o SALIDA.html] [-t TIMEOUT] [--no-checks] [-q]
```

| Parámetro | Descripción |
|---|---|
| `-c`, `--config` | **Obligatorio.** Fichero de configuración JSON. |
| `-o`, `--output` | Fichero HTML de salida. Sustituye al campo `output` del config (que entonces puede omitirse). Una ruta relativa lo es al directorio actual. |
| `-t`, `--timeout` | Timeout de conexión en segundos, por puerto y repartido entre sus direcciones IP (por defecto 10, o el campo `timeout` del config). |
| `--no-checks` | Solo comprueba la caducidad, sin análisis de Chrome ni PQC. |
| `-q`, `--quiet` | Suprime el detalle por sitio en la salida de consola. |

## Fichero de configuración

El `config.json` del repositorio es una demostración con servidores públicos
reales de Internet, de los cuatro tipos; sus resultados cambian con el tiempo.
Sustitúyelos por los tuyos y adapta `notify.command` a tu script de avisos.

```json
{
    "output": "./salida.html",
    "timeout": 10,
    "parallel": 4,
    "notify": {
        "days": 7,
        "command": "/usr/local/bin/notify.sh",
        "paramMessage": "-m",
        "paramColor": "-c",
        "colorKO": "#ff0000",
        "colorOK": "#00ff00",
        "errors": false,
        "summary": false
    },
    "checks": {
        "notifyChrome": true
    },
    "sites": [
        { "site": "www.google.com", "type": "web" },
        { "site": "www.akamai.com", "type": "web" },
        { "site": "smtp.gmail.com", "type": "smtp" },
        { "site": "imap.mail.yahoo.com", "type": "imap" },
        { "site": "github.com", "type": "ssh" },
        { "site": "vs-ssh.visualstudio.com", "type": "ssh", "port": 22, "user": "admin" }
    ]
}
```

| Campo | Obligatorio | Descripción |
|---|---|---|
| `output` | Sí, salvo con `-o` | Ruta del informe HTML que se genera en cada ejecución. |
| `timeout` | No | Timeout de conexión en segundos, por puerto (por defecto 10, mayor que 0). |
| `parallel` | No (por defecto 4) | Servidores que se comprueban a la vez; con `1`, de uno en uno. Los que comparten dirección IP nunca van en paralelo. |
| `notify.days` | No (por defecto 7) | Umbral de días para el estado crítico y las notificaciones. |
| `notify.command` | No | Comando a ejecutar cuando un certificado entra en umbral crítico. Si falta, no se notifica. |
| `notify.paramColor` / `notify.colorKO` | No | Parámetro del comando y valor del color crítico (se pasan con las comillas simples habituales). |
| `notify.paramMessage` | No | Parámetro del comando que recibe el mensaje de alerta. |
| `notify.colorOK` | No | Color de estado correcto, usado en el resumen. |
| `notify.errors` | No (por defecto `false`) | Notifica además los sitios que **no se han podido comprobar** (ERROR, o SSH sin saber cómo autentica). |
| `notify.summary` | No (por defecto `false`) | Envía al terminar un [resumen de la ejecución](#resumen-de-la-ejecución). |
| `checks.enabled` | No (por defecto `true`) | Activa el análisis de Chrome y PQC. |
| `checks.mail` | No (por defecto `true`) | Analiza también los sitios `smtp` e `imap`. |
| `checks.notifyChrome` | No (por defecto `false`) | Notifica además los sitios `web` afectados por Chrome (en cada ejecución). |
| `checks.notifyUrgent` | No (por defecto `false`) | Notifica además lo que hay que [retirar de inmediato](#recomendaciones-pqc-nsa-y-nist): DSA y grupos Diffie-Hellman obsoletos (en cada ejecución). |
| `checks.chromeDate` | No (por defecto `2027-03-15`) | Fecha del cambio de Chrome, en formato AAAA-MM-DD. |
| `checks.caFile` | No (por defecto, las raíces del sistema) | Fichero PEM con las raíces de tus **CA privadas**. Se suman a las del sistema, y a las que no estén ya entre ellas no se les aplica el cambio de Chrome. |
| `sites[].site` | Sí | Nombre de host del servidor. |
| `sites[].type` | Sí | Tipo de servidor: `web`, `smtp`, `imap` o `ssh` (no distingue mayúsculas). |
| `sites[].port` | No | Puerto del servidor. Sin él se usan los [habituales de cada tipo](#tipos-de-servidor-y-puertos-probados) (22 en `ssh`). |
| `sites[].user` | No | Solo `ssh`: usuario con el que se pregunta por los métodos de autenticación. |
| `checks.sshUser` | No (por defecto `certcheck`) | Usuario para los sitios `ssh` sin `user`. |

## Tipos de servidor y puertos probados

El script prueba los puertos en orden y se queda con el primero que responda:

| Tipo | Puertos y modo de conexión |
|---|---|
| `web` | 443 · TLS directo |
| `smtp` | 465 · TLS directo (SMTPS) → 587 · STARTTLS (EHLO + STARTTLS) → 25 · STARTTLS |
| `imap` | 993 · TLS directo (IMAPS) → 143 · STARTTLS (handshake propio del protocolo IMAP) |

La fecha de caducidad (`notAfter`) se extrae del certificado entregado durante el
handshake TLS. No se valida la cadena ni el nombre del host (solo interesa la
vigencia), por lo que funciona también con certificados autofirmados o vencidos,
y con servidores que solo admitan TLS 1.0/1.1.

### Otros puertos

Con `port` se comprueba **solo ese puerto**. El modo se deduce del número: en
`smtp`, 465 es TLS directo y 587 y 25 STARTTLS; en `imap`, 993 es TLS directo y
143 STARTTLS. En otro puerto de correo se prueba TLS directo y luego STARTTLS, y
en `web` siempre TLS directo.

Sirve también para vigilar varios puertos de un mismo servidor, con una entrada
por puerto:

```json
{ "site": "www.example.com", "type": "web", "port": 8443 },
{ "site": "mail.example.com", "type": "smtp", "port": 465 },
{ "site": "mail.example.com", "type": "smtp", "port": 587 }
```

Los sitios con `port` aparecen en los mensajes como `servidor:puerto`.

## Problemas del certificado

Con el análisis activado, bajo el nombre del sitio (y en la consola y la web) se
indica:

- que el certificado **no es válido para el nombre** configurado (se mira el SAN,
  como hacen los navegadores);
- que **la cadena no se puede validar**, con el motivo (autofirmado, falta una
  intermedia, CA desconocida…);
- que una CA de la cadena **caduca antes** que el certificado, dentro del plazo de
  aviso.

Son informativos: no cambian el estado ni notifican. Si usas una CA privada y no
está instalada en el equipo, indícala en `checks.caFile`.

## Semáforo de colores

El punto de corte es el valor `notify.days` (en adelante, *D*):

| Días restantes | Estado | Color |
|---|---|---|
| ≤ D (o ya caducado) | CRÍTICO | Rojo |
| ≤ D × 3 | AVISO | Naranja |
| > D × 3 | OK | Verde |

Además, los servidores a los que no se puede conectar aparecen como **ERROR** (gris).

## Afectación por Chrome (CA ECDSA P-256)

Según el [anuncio de Google](https://blog.google/security/keeping-https-connections-safe-in-chrome/),
desde el 15/03/2027 Chrome *prevé* dejar de confiar en las CA con clave ECDSA
P-256. El script revisa las claves de **todas las CA de la cadena** validada
(intermedias y raíz), no solo la fecha de caducidad:

| Resultado | Significado |
|---|---|
| AFECTADO | Hay una CA P-256. Hace falta un certificado de otra jerarquía; renovar con la misma no basta. |
| OK | Cadena validada hasta la raíz y sin CA P-256. |
| SIN COMPROBAR | No se pudo validar la cadena completa. |

El cambio **no afecta a las CA privadas instaladas localmente**, solo a las que
cuelgan de Chrome Root Store. Se consideran privadas las raíces instaladas en
`/usr/local/share/ca-certificates` (Debian) o `/etc/pki/ca-trust/source/anchors`
(RHEL), y las de `checks.caFile` que no estén ya entre las del sistema.

Chrome solo se usa para web: en `smtp`, `imap` y `ssh` no se comprueba ni se
muestra, y un informe sin sitios `web` no tiene columna «Chrome».

Una clave P-256 en el certificado del servidor (no en una CA) no rompe la
confianza: se muestra como aviso. La cadena se construye con las raíces del
equipo donde corre el script; Chrome podría elegir una ruta distinta.

## Recomendaciones PQC (NSA y NIST)

Se combinan tres fuentes:

- La guía de la NSA *Immediate Actions to Push Toward Post-Quantum*
  (PP-26-4956, diciembre 2026). Está pensada para sistemas de seguridad
  nacional de EE. UU., así que es un listón muy exigente: es normal que
  servidores bien configurados muestren fallos.
- La [declaración conjunta del 30/12/2026](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography)
  sobre qué algoritmos migrar antes, dirigida también al sector privado: de
  inmediato DSA, grupos Diffie-Hellman obsoletos y emparejamientos; pronto, las
  curvas primas distintas de P-384 y P-521.
- El [calendario de transición de NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines):
  P-256 y Ed25519 están obsoletas y **quedan prohibidas desde el 01/01/2028**;
  ya no se permiten DSA ni el intercambio de claves RSA de TLS 1.2 (PKCS#1 v1.5).

**Criterio de severidad:** es *fallo* no ofrecer lo post-cuántico, no elegirlo, o
aceptar algo roto o insuficiente. Es *aviso* ofrecer **además** algoritmos
clásicos sólidos, porque quien elige es el cliente. Es un criterio más
permisivo que el texto de la NSA, que pide retirar las curvas débiles y los
valores por defecto no PQC en sistemas de seguridad nacional.

**Cambio automático el 01/01/2028:** desde ese día los avisos sobre P-256 y
Ed25519 (claves de certificado, grupo `secp256r1`, y en SSH `ecdh-sha2-nistp256`
y las claves de host) pasan a **fallo**. Los híbridos con ML-KEM siguen siendo
válidos.

| Comprobación (TLS) | ✗ fallo | ! aviso |
|---|---|---|
| TLS 1.3 | No disponible | — |
| TLS 1.0 / 1.1 | Se aceptan | — |
| Intercambio de claves PQC | Sin ML-KEM | Híbrido sin ML-KEM-1024 (p. ej. solo X25519MLKEM768) |
| Preferencia PQC | Admite ML-KEM pero elige un grupo clásico ante un cliente que prefiere PQC | — |
| Grupos clásicos | `secp256r1`, desde 2028 | Admite además x25519, secp256r1, x448 o ffdhe2048 |
| Intercambio RSA (TLS 1.2) | Se acepta | — |
| DSA (TLS 1.2) | Se acepta DHE-DSS (urgente) | — |
| Grupo DHE (TLS 1.2) | Menos de 2048 bits, o grupos IKE 22 a 24 de RFC 5114 (urgente) | — |
| P-384 | — | No admite P-384 |
| Cifrado elegido | Negocia algo distinto de AES-256-GCM | — |
| Cifrados rotos | Acepta NULL, exportación, RC4, DES, 3DES o anónimos | — |
| Cifrados | Solo admite cifrados rotos, sin AES-256-GCM | Admite además otros cifrados |
| Claves (servidor, intermedias, raíz) | RSA menor de 2048, DSA o curva no reconocida; P-256 y Ed25519 desde 2028 | Sólida pero no CNSA: RSA 2048 a 3071, Ed448, ML-DSA-44/65, SLH-DSA. Obsoletas: P-256, Ed25519 |
| Vigencia NIST | — | Certificado P-256 o Ed25519 que caduca en 2028 o después |
| Firmas de la cadena | MD5, SHA-1 o DSA | SHA-256 |
| Autenticación PQC | — | El certificado no usa ML-DSA-87 |

Además, en los sitios `web` se informa de lo recomendado por Chrome (híbrido X25519MLKEM768 y
abandono de P-256), que es un criterio distinto del de CNSA 2.0.

La columna del informe resume: **n FALLO(S)**, **INCOMPLETO** (sin fallos pero
con algo sin comprobar), **n AVISO(S)** o **CUMPLE**. Estos resultados no cambian
el estado de caducidad, las notificaciones por caducidad ni el código de salida.

**No se puede verificar desde fuera** y queda para revisión manual: inventario de
la criptografía no TLS (IPsec, Wi-Fi, firma de código, identidades),
actualización de software y firmware, re-firmado, retirada de anclas antiguas,
responsables de cada certificado, plan de mitigación, aislamiento y detección en
tráfico. La criptografía basada en emparejamientos y los grupos DH de IPsec no
se ven desde TLS ni SSH. Los grupos clásicos y P-384 solo se sondean en TLS 1.3
(sin él quedan «no comprobado»). De los parámetros DHE de TLS 1.2 se miran el
tamaño y los grupos IKE 22 a 24, no si el primo es seguro. No se comprueba la
conformidad con RFC 10024 más allá de qué grupos se negocian.

**Conexiones adicionales:** el análisis abre del orden de 18 a 28 conexiones por
sitio, varias rechazadas a propósito. Si hay fail2ban o límites de conexión,
conviene incluir en la lista blanca el equipo que ejecuta el script o usar
`checks.mail: false`. Solo se analiza el puerto en el que se obtuvo el
certificado (en correo, normalmente 465 y 993; no 25 ni 587).

## Servidores SSH

```json
{ "site": "host.example.org", "type": "ssh" },
{ "site": "host.example.org", "type": "ssh", "port": 2222, "user": "admin" }
```

No hay caducidad: el **estado** lo decide la autenticación, que debe ser solo por
clave pública.

| Métodos anunciados | Estado |
|---|---|
| Solo `publickey` | OK |
| `password` o `keyboard-interactive`, o acceso sin autenticación | CRÍTICO + notificación en cada ejecución |
| Otros (`gssapi-*`, `hostbased`) o no se ha podido averiguar | AVISO |
| No se puede conectar | ERROR |

Se usa el cliente `ssh` del sistema (`ssh -F /dev/null`, sin leer tu
configuración, claves ni agente) pidiendo el método `none`: el servidor responde
con la lista de métodos y no se prueba ninguna contraseña. La comprobación se
hace también con `--no-checks` o `checks.enabled: false`.

**Límites:** el resultado vale para el usuario preguntado y la IP desde la que se
ejecuta. Reglas `Match User` / `Match Address` pueden permitir contraseña a otros
usuarios u orígenes sin que se vea. Con `keyboard-interactive` se asume que pide
contraseña, aunque podría ser un segundo factor.

**fail2ban:** cada ejecución abre 2 conexiones por sitio SSH y, con un usuario
inexistente, deja líneas «Invalid user» en el log, que la regla `sshd` cuenta.
Conviene poner en la lista blanca el equipo que ejecuta el script, o indicar un
usuario real en `user` / `checks.sshUser`.

**Algoritmos** (se leen del `KEXINIT`, mismo criterio de severidad):

| Comprobación | ✗ fallo | ! aviso |
|---|---|---|
| Intercambio PQC | Sin `mlkem*` ni `sntrup*` | Sin ML-KEM-1024, o solo `sntrup*` (no es estándar de NIST) |
| Intercambio clásico | `ecdh-sha2-nistp256`, desde 2028 | Se ofrece además |
| Obsoletos | kex SHA-1 o group1, cifrados CBC/3DES/arcfour, MAC MD5, claves `ssh-rsa`/`ssh-dss`, cifrado o MAC `none` | — |
| Terrapin (CVE-2023-48795) | `chacha20-poly1305`, o CBC con MAC `-etm`, sin «strict kex» | — |
| MAC | Ningún MAC SHA-2 ni cifrado autenticado | Ofrece además HMAC-SHA1 o UMAC-64 |
| Cifrados | Sin AES-256-GCM | Ofrece además otros |
| Clave de host | — | Sin ML-DSA-87 |
| Clave de host elíptica | Ed25519 o P-256, desde 2028 | Ed25519 o P-256 |

No se mide el tamaño de las claves de host RSA.

## Informe HTML (`output`)

Informe generado a partir del `config.json` del repositorio:

```bash
python3 check_certs.py -c config.json     # escribe ./salida.html
```

<a href="imgs/servers-config.png"><img src="imgs/servers-config.png" width="800"
alt="Informe HTML con seis servidores: chips de resumen, tabla de estados y dos análisis desplegados"></a>

Arriba, los contadores; debajo, una fila por servidor, con los críticos primero.
En el ejemplo hay dos «Ver análisis» desplegados: un SSH en estado **CRÍTICO**
porque admite contraseña y un sitio `web` con el detalle de Chrome y PQC. En
correo y SSH la columna «Chrome» queda en «—», porque no se comprueba.

- Página autónoma (CSS embebido, sin recursos externos), responsiva: en pantallas
  estrechas la tabla se convierte en fichas por sitio.
- Adaptación al tema del sistema que la visualiza (claro u oscuro) con la media
  query `prefers-color-scheme`; si el navegador no la soporta se muestra el tema
  claro.
- Interruptor claro/oscuro en el pie de página, en la misma línea que la fecha
  de la última comprobación, con un icono de sol a la izquierda y una luna a la
  derecha (se resalta el lado activo): por defecto sigue al sistema y reacciona
  a sus cambios en vivo; al elegir manualmente un tema fija ese modo (desancla
  únicamente cuando se vuelve a elegir el modo activo del sistema).
- Cabecera con la fecha de la última comprobación y los umbrales aplicados.
- Chips resumen con el total y la cuenta por estado.
- Tabla con: sitio, puerto/modo de conexión, tipo, fecha de caducidad, días
  restantes, estado (etiqueta con código de colores y fila
  coloreada), Chrome (solo si hay sitios `web`) y PQC (NSA/NIST), con el detalle desplegable «Ver análisis», que también se abre y se cierra
  pinchando en la etiqueta de la columna PQC (NSA/NIST). Abierto, se cierra además
  con el aspa que aparece bajo esa etiqueta.
- Orden: primero el grupo crítico (rojo), luego aviso (naranja), luego verde;
  los errores al final. Dentro de cada grupo, primero los que caducan antes
  (desempate alfabético por nombre de site).
- Todas las fechas se muestran en la **hora local** con su diferencia respecto a
  UTC, por ejemplo `19/12/2026 09:07 (UTC+01:00)`.

El informe se escribe de forma atómica (quien lo lea nunca lo verá a medias),
conservando dueño y permisos del fichero que sustituye.

## Notificaciones

Cada sitio en estado crítico (días restantes ≤ `notify.days`, incluidos «caduca
hoy» y los ya caducados) dispara la ejecución de:

```
<command> '<paramColor>' '<colorKO>' '<paramMessage>' '<mensaje>'
```

con los valores entre comillas simples del config. El mensaje es del tipo:

- `ALERTA: el certificado SSL/TLS de mail.example.com (imap) caduca en 6 día(s)`
- `ALERTA: el certificado SSL/TLS de X (web) caduca hoy`
- `ALERTA: el certificado SSL/TLS de X (web) está caducado desde hace 4 día(s)`
- `ALERTA: el servidor SSH X:22 permite contraseña (publickey, password)`
- `ALERTA: no se puede comprobar X (web): puerto 443 (tls): …` (solo con `notify.errors`)
- `ALERTA: X:22 (ssh) usa criptografía que hay que retirar ya. Clave de host obsoleta: …` (solo con `checks.notifyUrgent`)

El comando se ejecuta a través del shell con `shlex.quote` (seguro ante espacios
y comillas). Si falla, se registra un aviso por stderr y el script termina con
código de salida 1. Cada aviso concreto se envía una sola vez por ejecución,
y el comando tiene 60 segundos para terminar.

### Avisar de los sitios que no se pueden comprobar

Por defecto, un servidor caído o inaccesible solo aparece como ERROR en el
informe. Para recibir además un aviso, actívalo en el config:

```json
"notify": { "errors": true }
```

(junto al resto de campos de `notify`). Se avisa en cada ejecución mientras siga
sin poder comprobarse, también si el fallo es pasajero.

### Resumen de la ejecución

Con `"summary": true` en `notify` se envía **siempre** un último mensaje, una vez
escrito el informe: si deja de llegar, es que la comprobación ya no se ejecuta.

- `check_certs: comprobados 20 sitio(s): 19 ok, 1 aviso, 0 crítico(s), 0 error(es)`

Va con `colorOK`, o con `colorKO` si hay algún crítico o error.

## Salida de consola

```
[OK     ] www.example.com (web, puerto 443/tls): caduca en 89 día(s)
[CRÍTICO] mail.example.com (imap, puerto 993/tls): caduca en 6 día(s)
[OK     ] ssh.example.com:22 (ssh): solo clave pública
[ERROR  ] noexiste.example.com (web): puerto 443 (tls): [Errno 8] nodename...
[NOTIF  ] ALERTA: el certificado SSL/TLS de mail.example.com (imap) caduca en 6 día(s)
Informe: ./salida.html
Comprobados 20 sitio(s): 20 ok, 0 aviso, 0 crítico(s), 0 error(es).
```

Con `-q` solo aparece el resumen final (los avisos se envían igual).

## Código de salida

| Código | Significado |
|---|---|
| 0 | Todo correcto (incluye estados críticos notificados con éxito). |
| 1 | Error de configuración, ejecución de algún comando de notificación fallida, o config inválido. |

## Automatización (cron)

```cron
# Cada día a las 09:00
0 9 * * * /usr/local/bin/python3 /ruta/a/check_certs.py -c /ruta/a/config.json >> /ruta/a/check_certs.log 2>&1
```

## Requisitos

- **Análisis completo: Python 3.10 o posterior**, con cualquier OpenSSL: los
  sondeos de TLS 1.3 (grupos, cifrados, preferencia PQC) usan un ClientHello
  propio. Entre 3.10 y 3.12 la cadena se lee con un método interno de `ssl`.
  Con Python anterior la columna Chrome queda «sin comprobar».
- Con Python anterior a 3.15 u OpenSSL anterior a 3.5 no se puede leer el
  certificado ni la caducidad de un servidor que *solo* admita ML-KEM-1024 (sale
  como ERROR).
- Ojo en cron con macOS: `/usr/bin/python3` es 3.9 (columna Chrome «sin comprobar»).
- En Linux las raíces se toman de `/etc/ssl/certs/ca-certificates.crt` o
  `/etc/pki/tls/certs/ca-bundle.crt`.
- Python 3.7+ para la caducidad (solo biblioteca estándar: `argparse`, `dataclasses`, `datetime`,
  `errno`, `html`, `ipaddress`, `json`, `math`, `os`, `re`, `shlex`, `socket`, `ssl`, `stat`,
  `string`, `subprocess`, `sys`, `tempfile`, `threading`, `time`, `warnings`, `collections`,
  `concurrent.futures`, `typing`).
- Para los sitios `ssh`, el cliente OpenSSH (`ssh`) en el `PATH`.
- Acceso de red a los puertos HTTPS/SMTP/IMAP/SSH de los sitios configurados.

## Ficheros

| Fichero | Descripción |
|---|---|
| `check_certs.py` | Script principal. |
| `config.json` | Configuración de demostración: sitios públicos, umbrales y notificaciones. |
| `server.py`, `web/` | Interfaz web. |
| `tests/` | Pruebas, solo contra servidores locales: `python3 -m unittest discover -s tests` (necesitan `openssl`). |
| `imgs/` | Capturas de esta documentación. |
| `salida.html` | Informe HTML generado (nombre según `output`). |
| `CHANGELOG.md` | Histórico de modificaciones y evolutivos. |
| `README-EN.md`, `CHANGELOG-EN.md` | Versiones en inglés. |
| `LICENSE` | Licencia MIT. |

## Interfaz web interactiva (Docker)

`server.py` sirve una página que pide un servidor y su tipo (`web`, `smtp`, `imap`, `ssh`) y ejecuta al vuelo
las mismas comprobaciones de `check_certs.py`, mostrando el resultado en la propia página. Pensada para intranet:
**no tiene autenticación**.

Escribe el servidor, elige el tipo y pulsa **Comprobar** (el puerto es opcional; con `ssh` se puede indicar
además el usuario). El resultado muestra el recuento de fallos, avisos y OK, el resumen post-cuántico, la caducidad y
el detalle del análisis. Chrome solo aparece en los sitios `web`:

<table>
<tr>
<td width="50%" valign="top"><a href="imgs/www-google-com.png"><img src="imgs/www-google-com.png" alt="Resultado de un sitio web, con la caja y los hallazgos de Chrome" width="100%"></a><br><sub>Tipo <code>web</code>: incluye la caja «Chrome» y sus hallazgos. El fallo de Chrome suma en «Fallos graves», pero no en «PQC (NSA/NIST)».</sub></td>
<td width="50%" valign="top"><a href="imgs/smtp-gmail-com.png"><img src="imgs/smtp-gmail-com.png" alt="Resultado de un servidor SMTP, sin comprobaciones de Chrome" width="100%"></a><br><sub>Tipo <code>smtp</code>: mismo análisis TLS y PQC, sin nada de Chrome.</sub></td>
</tr>
</table>

Todas las URLs cuelgan de `/certs/` (`/` redirige ahí y el resto responde 404), así que se puede publicar tras un proxy inverso
que reenvíe ese path sin recortarlo
(ver [cómo publicarlo con seguridad](#publicarlo-en-internet-con-un-proxy-inverso)).

```bash
docker compose up -d --build     # http://servidor:8080/ (redirige a /certs/)
```

Mientras se comprueba un servidor, el botón **Parar** detiene el análisis también en el servidor.

Los ajustes (días de aviso, timeout, bloque `checks`) están al principio de `server.py`; tras cambiarlos,
`docker compose up -d --build`. Sin Docker: `python3 server.py` (variables `PORT`, `MAX_SCANS`).

### Publicarlo en Internet con un proxy inverso

> [!CAUTION]
> **NUNCA expongas esta web a Internet sin una autenticación fuerte delante.** No tiene autenticación propia
> y se conecta a **lo que le pidan**:
>
> - Admite IP privadas y nombres internos (`127.0.0.1`, `10.x`, `192.168.x`…) y cualquier puerto:
>   un extraño podría **explorar tu red interna** desde dentro.
> - Los escaneos a terceros salen **desde tu IP**: las quejas por abuso te llegarán a ti.
> - Bastan unas pocas peticiones para dejarla sin servicio (`MAX_SCANS` es 4).
>
> Pon delante un proveedor de identidad con **MFA o passkeys**. La autenticación básica (usuario y contraseña)
> es insuficiente. Si no necesitas que sea pública, una VPN es aún más segura. Protege **todo, incluida
> `/certs/api/`**: proteger solo la página no sirve, porque a la API se le puede llamar directamente.

Además, impide que se pueda esquivar el proxy: en `docker-compose.yml`, publica el puerto solo en local
(tal como viene, `"8080:8080"`, escucha en todas las interfaces):

```yaml
    ports:
      - "127.0.0.1:8080:8080"
```

Los ejemplos suponen el proxy en la misma máquina que el contenedor. Cambia `certs.example.com`, las rutas
de los certificados y los datos de tu proveedor de identidad, que es quien exige el MFA o la passkey.

#### NGINX

La autenticación se delega con `auth_request` en un servicio aparte (SSO). Las direcciones de validación y
de inicio de sesión son **de ejemplo**: usa las que indique la documentación de tu proveedor, que puede
pedir además otras cabeceras o rutas.

```nginx
# Límite de peticiones (opcional); va fuera de «server», en el contexto http
limit_req_zone $binary_remote_addr zone=certs:1m rate=10r/m;

server {
    listen 80;
    server_name certs.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name certs.example.com;
    ssl_certificate     /etc/ssl/certs.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/certs.example.com/privkey.pem;

    # Autenticación para TODO el sitio, API incluida
    auth_request /_auth;
    error_page 401 = @login;

    location = /_auth {
        internal;
        proxy_pass http://127.0.0.1:9000/validate;    # tu proveedor
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URL $scheme://$host$request_uri;
    }
    location @login {
        return 302 https://auth.example.com/?rd=$scheme://$host$request_uri;
    }

    # Un análisis lento puede superar los 60 s por defecto
    proxy_read_timeout 300s;

    location /certs/ {
        proxy_pass http://127.0.0.1:8080;    # sin «/» final: se conserva /certs/
    }
    location = /certs/api/scan {
        limit_req zone=certs burst=5 nodelay;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

#### Apache

Usa OpenID Connect con [mod_auth_openidc](https://github.com/OpenIDC/mod_auth_openidc) (módulos `ssl`,
`proxy`, `proxy_http` y `auth_openidc`; en Debian, `a2enmod`). `Require valid-user` deja pasar a cualquier
usuario de tu proveedor: restrínjelo allí o con `Require claim`.

```apache
<VirtualHost *:80>
    ServerName certs.example.com
    Redirect permanent / https://certs.example.com/
</VirtualHost>

<VirtualHost *:443>
    ServerName certs.example.com
    SSLEngine on
    SSLCertificateFile    /etc/ssl/certs.example.com/fullchain.pem
    SSLCertificateKeyFile /etc/ssl/certs.example.com/privkey.pem

    # Autenticación para TODO el sitio, API incluida
    OIDCProviderMetadataURL https://auth.example.com/.well-known/openid-configuration
    OIDCClientID            certs
    OIDCClientSecret        CAMBIA_ESTO
    OIDCCryptoPassphrase    CAMBIA_ESTO_TAMBIEN
    OIDCRedirectURI         https://certs.example.com/oidc/callback

    <Location "/">
        AuthType openid-connect
        Require valid-user
    </Location>

    RedirectMatch permanent "^/certs$" "/certs/"
    # Un análisis lento puede superar el timeout habitual
    ProxyTimeout 300
    ProxyPass        "/certs/" "http://127.0.0.1:8080/certs/"
    ProxyPassReverse "/certs/" "http://127.0.0.1:8080/certs/"
</VirtualHost>
```

Comprueba al terminar, **sin haber iniciado sesión**, que ni la página ni la API responden:

```bash
curl -si https://certs.example.com/certs/ | head -1
curl -si -X POST https://certs.example.com/certs/api/scan -d '{"site":"example.com"}' | head -1
# ambas deben dar 302 (al inicio de sesión) o 401, nunca 200
```

## Licencia

[MIT](LICENSE)
