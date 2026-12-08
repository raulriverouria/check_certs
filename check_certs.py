#!/usr/bin/env python3
"""Comprobador de certificados SSL/TLS y de servidores SSH.

Lee un fichero de configuración JSON (parámetro -c) con la lista de sitios
a comprobar (tipos «web», «smtp», «imap» y «ssh»), genera una página HTML con el
nombre, tipo, fecha de caducidad y días restantes de cada certificado, y
cuando a un certificado le quedan igual o menos días que ``notify.days``
ejecuta el comando de notificación configurado (``notify.command``)
pasándole ``notify.paramColor`` con ``notify.colorKO`` y
``notify.paramMessage`` con un mensaje descriptivo.

Además informa de:

* Si Chrome dejará de confiar en el certificado porque su cadena contiene una
  CA con clave ECDSA P-256 (a partir del 15/03/2027).
  https://blog.google/security/keeping-https-connections-safe-in-chrome/
* Si el servidor sigue las recomendaciones comprobables desde fuera de la guía
  de la NSA «Immediate Actions to Push Toward Post-Quantum» (PP-26-4956,
  diciembre 2026).

En los sitios «ssh» (campo opcional ``port``, 22 por defecto) comprueba que
solo se admita autenticación por clave pública y qué algoritmos post-cuánticos
ofrece. Usa el cliente ``ssh`` del sistema, sin enviar contraseñas ni claves.

El análisis completo funciona desde Python 3.10, con cualquier versión de
OpenSSL; con Python anterior no se puede leer la cadena y la parte del
certificado se marca «no comprobado».

Uso:
    python3 check_certs.py -c config.json [-o SALIDA.html] [-t TIMEOUT] [--no-checks] [-q]
"""

import _ssl
import argparse
import dataclasses
import datetime as dt
import html
import json
import math
import os
import re
import shlex
import socket
import ssl
import string
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import timezone
from typing import Optional

TIMEOUT_DEFAULT = 10
SMTP_EHLO = b"EHLO certcheck.local\r\n"
IMAP_TAG = b"ck01"

# Puertos y modo de conexión probados en orden por tipo de servicio.
ENDPOINTS = {
    "web": ((443, "tls"),),
    "smtp": ((465, "tls"), (587, "starttls"), (25, "starttls")),
    "imap": ((993, "tls"), (143, "starttls")),
}

# Fecha anunciada por Chrome (es una intención: configurable en checks.chromeDate).
CHROME_P256_DATE = dt.date(2027, 3, 15)

STATUS_LABELS = {"ok": "OK", "warn": "AVISO", "ko": "CRÍTICO", "error": "ERROR"}

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

_NOT_AFTER_RE = re.compile(
    r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s+(\d{4})(?:\s+\S+)?$"
)

_CSS = """
:root{color-scheme:light;--bg:#f3f5f9;--card:#fff;--text:#1f2833;--muted:#68737f;--border:#e4e8ee;
--thead:#fafbfc;--type-bg:#f7f9fb;--shadow:0 1px 2px rgba(25,35,55,.06);--pill-text:#fff;
--ko:#d93025;--ko-bg:#fdecea;--warn:#d97a00;--warn-bg:#fdf3e3;--ok:#177a3d;--ok-bg:#e9f6ee;--err:#6b7280;--err-bg:#eef0f3;
--switch:#d3dae3;--switch-on:#2f3b4d;--switch-thumb:#fff}
@media (prefers-color-scheme:dark){
:root:not([data-theme="light"]){color-scheme:dark;--bg:#14181f;--card:#1e242d;--text:#e8eaf0;--muted:#96a0ab;--border:#333b48;
--thead:#1a2028;--type-bg:#272e38;--shadow:0 1px 2px rgba(0,0,0,.5);--pill-text:#12161d;
--ko:#ff8177;--ko-bg:#40201f;--warn:#ffb35c;--warn-bg:#3e2f15;--ok:#5bc98a;--ok-bg:#1a3526;--err:#a3adb8;--err-bg:#2a2f37;
--switch:#3a4250;--switch-on:#5d6b7d;--switch-thumb:#e8eaf0}
}
/* Tema forzado desde el interruptor del pie; prevalece sobre el del sistema */
:root[data-theme="light"]{color-scheme:light}
:root[data-theme="dark"]{color-scheme:dark;--bg:#14181f;--card:#1e242d;--text:#e8eaf0;--muted:#96a0ab;--border:#333b48;
--thead:#1a2028;--type-bg:#272e38;--shadow:0 1px 2px rgba(0,0,0,.5);--pill-text:#12161d;
--ko:#ff8177;--ko-bg:#40201f;--warn:#ffb35c;--warn-bg:#3e2f15;--ok:#5bc98a;--ok-bg:#1a3526;--err:#a3adb8;--err-bg:#2a2f37;
--switch:#3a4250;--switch-on:#5d6b7d;--switch-thumb:#e8eaf0}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;line-height:1.5;-webkit-font-smoothing:antialiased}
.wrap{max-width:1180px;margin:0 auto;padding:28px 18px 40px}
h1{margin:0;font-size:1.5rem;letter-spacing:-.3px}
.generated{margin:6px 0 0;font-size:.85rem;color:var(--muted)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0 14px}
.chip{display:inline-flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--border);border-radius:999px;padding:5px 14px;font-size:.83rem}
.chip b{font-size:.92rem}
.dot{width:9px;height:9px;border-radius:50%;flex:none}
.dot-total{background:var(--muted)}
.dot-ok{background:var(--ok)}
.dot-warn{background:var(--warn)}
.dot-ko{background:var(--ko)}
.dot-error{background:var(--err)}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;overflow:auto;box-shadow:var(--shadow)}
table{width:100%;border-collapse:collapse}
th,td{padding:11px 16px;text-align:left;font-size:.92rem;vertical-align:middle}
thead th{font-size:.72rem;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);background:var(--thead);border-bottom:1px solid var(--border)}
tbody td{border-bottom:1px solid var(--border)}
tbody tr:last-child td{border-bottom:0}
tbody tr.ko{background:var(--ko-bg)}
tbody tr.warn{background:var(--warn-bg)}
tbody tr.ok{background:var(--ok-bg)}
tbody tr.error{background:var(--err-bg)}
.host{font-weight:600;word-break:break-all}
.port{display:block;color:var(--muted);font-size:.73rem;margin-top:1px}
.type{display:inline-block;padding:2px 9px;border:1px solid var(--border);border-radius:6px;background:var(--type-bg);color:var(--muted);font-size:.74rem;text-transform:uppercase;letter-spacing:.6px}
.days{font-weight:700;font-size:1.05rem}
.days.ko{color:var(--ko)}
.days.warn{color:var(--warn)}
.days.ok{color:var(--ok)}
.pill{display:inline-flex;align-items:center;padding:3px 12px;border-radius:999px;font-size:.73rem;font-weight:700;letter-spacing:.5px;color:var(--pill-text)}
.pill-ko{background:var(--ko)}
.pill-warn{background:var(--warn)}
.pill-ok{background:var(--ok)}
.pill-error{background:var(--err)}
.muted{color:var(--muted);font-size:.84em}
.errmsg{display:block;margin-top:2px;color:var(--ko);font-size:.76rem;max-width:460px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.foot{margin-top:18px;display:flex;flex-wrap:wrap;justify-content:center;align-items:center;column-gap:.8em;row-gap:.4em;text-align:center;color:var(--muted);font-size:.76rem}
.theme{display:inline-flex;align-items:center;gap:.5em;cursor:pointer;user-select:none;-webkit-user-select:none}
.theme input{position:absolute;opacity:0;width:1px;height:1px;pointer-events:none}
.theme .icon{display:inline-flex;color:var(--muted);transition:color .15s}
.theme .icon svg{display:block}
.theme input:not(:checked)~.icon-sun{color:var(--text)}
.theme input:checked~.icon-moon{color:var(--text)}
.theme input:checked~.track{background:var(--switch-on)}
.theme input:checked~.track::before{transform:translateX(14px)}
.theme input:focus-visible~.track{outline:2px solid var(--switch-on);outline-offset:2px}
.theme .track{position:relative;flex:none;width:32px;height:18px;border-radius:999px;background:var(--switch);transition:background-color .15s}
.theme .track::before{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:var(--switch-thumb);box-shadow:0 1px 2px rgba(0,0,0,.25);transition:transform .15s}
/* con el análisis abierto, el resto de la fila se alinea arriba */
tbody tr:has(details[open]) td{vertical-align:top}
.pill{white-space:nowrap}
.pill-btn{border:0;font-family:inherit;line-height:inherit;cursor:pointer}
.pill-btn:hover{filter:brightness(1.08);text-decoration:underline}
.pill-btn:focus-visible{outline:2px solid var(--text);outline-offset:2px}
details{max-width:520px;margin-top:6px;font-size:.78rem;font-weight:400;word-break:normal}
summary{cursor:pointer;color:var(--muted)}
.pqc{display:inline-flex;flex-direction:column;align-items:center;gap:6px}
.close-btn{flex:none;width:26px;height:26px;padding:0 0 2px;border:1px solid var(--muted);border-radius:50%;background:var(--card);color:var(--text);font:inherit;font-size:1.2rem;line-height:1;cursor:pointer}
.close-btn:hover,.close-btn:focus-visible{color:var(--ko);border-color:var(--ko)}
.close-btn:focus-visible{outline:2px solid var(--ko)}
.close-btn[hidden]{display:none}
details ul{margin:6px 0 0;padding:0;list-style:none;max-width:520px}
details li{margin:3px 0}
.f-pass b{color:var(--ok)}
.f-fail b{color:var(--ko)}
.f-warn b{color:var(--warn)}
.f-unknown b{color:var(--err)}
.auth{display:block;margin-top:2px;font-size:.76rem;font-weight:400;max-width:460px}
.auth.ko{color:var(--ko);font-weight:700}
.auth.warn{color:var(--warn)}
.auth.ok{color:var(--ok)}
.notes{margin-top:16px;color:var(--muted);font-size:.78rem}
@media (max-width:820px){
.wrap{padding:18px 10px 30px}
h1{font-size:1.2rem}
thead{display:none}
table,tbody,tr,td{display:block;width:100%}
tbody tr{border-bottom:1px solid var(--border);padding:6px 0}
tbody tr:last-child{border-bottom:0}
tbody td{display:flex;justify-content:space-between;align-items:center;gap:14px;border:0;padding:7px 14px}
tbody td::before{content:attr(data-label);font-size:.67rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);flex:none}
.errmsg{white-space:normal;max-width:100%}
tbody td.unused{display:none}
td[data-label="Sitio"]>div{min-width:0;flex:1}
tbody tr:has(details[open]) td[data-label="Sitio"],
tbody tr:has(details[open]) td[data-label="PQC (NSA)"]{align-items:flex-start}
}
"""

_HTML = string.Template("""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Certificados SSL/TLS y SSH · estado</title>
<style>
$CSS</style>
</head>
<body>
<main class="wrap">
  <header>
    <h1>Certificados SSL/TLS y servidores SSH</h1>
    <p class="generated">Última comprobación: <b>$GENERATED</b> — <span class="muted">rojo cuando quedan ≤ $WARN días · naranja cuando quedan ≤ $WARN3 días</span></p>
  </header>
  <section class="chips">
$CHIPS
  </section>
  <section class="card">
    <table>
      <thead>
        <tr><th>Sitio</th><th>Tipo</th><th>Caduca</th><th>Días restantes</th><th>Estado</th>$CHROME_TH<th>PQC (NSA)</th></tr>
      </thead>
      <tbody>
$ROWS
      </tbody>
    </table>
  </section>
$NOTES
  <footer class="foot">$FOOT<label class="theme"><input type="checkbox" id="theme-switch" aria-label="Cambiar entre tema claro y oscuro"><span class="icon icon-sun" aria-hidden="true"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg></span><span class="track"></span><span class="icon icon-moon" aria-hidden="true"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79z"/></svg></span></label></footer>
</main>
<script>
(function(){
  var doc=document.documentElement;
  var sw=document.getElementById("theme-switch");
  var mq=window.matchMedia?window.matchMedia("(prefers-color-scheme:dark)"):null;
  function systemMode(){return mq&&mq.matches?"dark":"light";}
  var pinned=false;
  // pinned=false sigue el tema del sistema (no se fija data-theme en <html>)
  function render(mode,p){
    pinned=p;
    if(pinned){doc.setAttribute("data-theme",mode);}else{doc.removeAttribute("data-theme");}
    sw.checked=mode==="dark";
  }
  Array.prototype.forEach.call(document.querySelectorAll(".pill-btn"),function(btn){
    var row=btn.closest("tr");
    var details=row.querySelector("details");
    var close=row.querySelector(".close-btn");
    btn.addEventListener("click",function(){
      details.open=!details.open;
      if(details.open){details.scrollIntoView({block:"nearest"});}
    });
    close.addEventListener("click",function(){
      details.open=false;
      // el aspa desaparece: el foco vuelve a «Ver análisis»
      details.querySelector("summary").focus();
    });
    // también refleja los cambios hechos desde «Ver análisis»
    details.addEventListener("toggle",function(){
      btn.setAttribute("aria-expanded",details.open?"true":"false");
      close.hidden=!details.open;
    });
  });
  render(systemMode(),false);
  sw.addEventListener("change",function(){
    var mode=sw.checked?"dark":"light";
    // si el modo elegido coincide con el del sistema se retoma el seguimiento automático
    render(mode,mode!==systemMode());
  });
  function onSystemChange(){if(!pinned){render(systemMode(),false);}}
  if(mq){
    if(mq.addEventListener){mq.addEventListener("change",onSystemChange);}
    else if(mq.addListener){mq.addListener(onSystemChange);}
  }
})();
</script>
</body>
</html>
""")


# Grupos que se ofrecen cuando el sondeo no restringe ninguno. Los de ML-KEM-1024
# no van en la lista por defecto de OpenSSL y un servidor CNSA 2.0 puede exigirlos.
_ALL_GROUPS = ("X25519MLKEM768:x25519:secp256r1:secp384r1:secp521r1:x448:ffdhe2048:ffdhe3072:"
               "SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024")


# Orden de un cliente que prefiere PQC; como un navegador, envía clave de los dos primeros tipos.
_PQC_FIRST_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024",
                     "x25519", "secp256r1", "secp384r1", "secp521r1", "x448", "ffdhe2048", "ffdhe3072")
_BROWSER_SHARES = ("X25519MLKEM768", "x25519")


def _offer_all_groups(ctx: ssl.SSLContext) -> None:
    if hasattr(ctx, "set_groups"):
        try:
            ctx.set_groups(_ALL_GROUPS)
        except (ValueError, ssl.SSLError):
            pass  # OpenSSL sin ML-KEM: se mantienen los grupos por defecto


class CertCheckError(Exception):
    """No se ha podido obtener la fecha de caducidad del certificado."""


@dataclasses.dataclass
class SiteStatus:
    site: str
    type: str
    status: str  # ok | warn | ko | error
    days: Optional[int] = None
    expiry: Optional[dt.datetime] = None
    port: Optional[int] = None
    mode: Optional[str] = None
    error: Optional[str] = None
    analysis: Optional["Analysis"] = None
    auth: Optional[str] = None            # solo ssh: resumen de la autenticación
    methods: Optional[list] = None        # solo ssh: métodos que anuncia el servidor

    @property
    def label(self) -> str:
        return f"{self.site}:{self.port}" if self.type == "ssh" and self.port else self.site


def classify(days: int, warn_days: int) -> str:
    if days <= warn_days:
        return "ko"
    if days <= warn_days * 3:
        return "warn"
    return "ok"


def local_expiry_str(expiry: dt.datetime) -> str:
    """Convierte una fecha a la hora local y la formatea con su diferencia respecto a UTC."""
    local = expiry.astimezone()
    offset_minutes = int(local.utcoffset().total_seconds() // 60)
    sign = "+" if offset_minutes >= 0 else "-"
    hours, minutes = divmod(abs(offset_minutes), 60)
    return f"{local:%d/%m/%Y %H:%M} (UTC{sign}{hours:02d}:{minutes:02d})"


def days_remaining(expiry: dt.datetime, now: Optional[dt.datetime] = None) -> int:
    now = now or dt.datetime.now(timezone.utc)
    return math.floor((expiry - now).total_seconds() / 86400)


class ScanCancelled(OSError):
    """El usuario ha detenido el análisis."""


class Cancellation:
    """Permite detener desde otro hilo el análisis que corre en el hilo que la activa."""

    def __init__(self):
        self.event = threading.Event()
        self._lock = threading.Lock()
        self._sock = None  # duplicado de la conexión en curso (wrap_socket desmonta el original)
        self._proc = None

    def watch(self, sock=None, proc=None):
        with self._lock:
            if self.event.is_set():
                raise ScanCancelled("análisis detenido")
            if sock is not None:
                self._drop()
                self._sock = sock.dup()
            self._proc = proc

    def _drop(self):
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def cancel(self):
        with self._lock:
            self.event.set()
            if self._sock is not None:
                try:
                    self._sock.shutdown(socket.SHUT_RDWR)  # desbloquea la lectura en curso
                except OSError:
                    pass
            if self._proc is not None:
                self._proc.kill()

    def close(self):
        with self._lock:
            self._drop()
            self._proc = None


current = threading.local()  # current.cancel: la usa server.py; en línea de órdenes no existe


def _connect(host: str, port: int, timeout: float) -> socket.socket:
    """Como socket.create_connection, pero `timeout` es el máximo para el conjunto de las
    direcciones del nombre (no para cada una): se reparte entre las que quedan por probar."""
    cancel = getattr(current, "cancel", None)
    addresses = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    deadline = time.monotonic() + timeout
    error = OSError("el nombre no tiene direcciones")
    for index, (family, kind, proto, _, address) in enumerate(addresses):
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(max(deadline - time.monotonic(), 0.1) / (len(addresses) - index))
            if cancel:
                cancel.watch(sock=sock)
            sock.connect(address)
            sock.settimeout(timeout)
            return sock
        except OSError as exc:
            error = exc
            if sock is not None:
                sock.close()
            if isinstance(exc, ScanCancelled):
                break
    raise error


def _read_until(sock: socket.socket, ready, max_bytes: int = 65536) -> bytes:
    buf = b""
    while not ready(buf):
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) >= max_bytes:
            break
    return buf


def _smtp_starttls(sock: socket.socket) -> None:
    banner = _read_until(sock, lambda b: b"\n" in b)
    if banner[:3] != b"220":
        raise ConnectionError(f"saludo SMTP inesperado: {banner[:80]!r}")
    sock.sendall(SMTP_EHLO)
    ehlo = _read_until(sock, lambda b: b"\r\n250 " in b or b"\n250 " in b or b.startswith(b"250 "))
    if b"250" not in ehlo:
        raise ConnectionError(f"EHLO rechazado: {ehlo[:80]!r}")
    sock.sendall(b"STARTTLS\r\n")
    reply = _read_until(sock, lambda b: b"\n" in b)
    if reply[:3] != b"220":
        raise ConnectionError(f"STARTTLS rechazado: {reply[:80]!r}")


def _imap_starttls(sock: socket.socket) -> None:
    greeting = _read_until(sock, lambda b: b"\n" in b)
    if not greeting.startswith(b"*"):
        raise ConnectionError(f"saludo IMAP inesperado: {greeting[:80]!r}")
    sock.sendall(IMAP_TAG + b" STARTTLS\r\n")
    reply = _read_until(sock, lambda b: IMAP_TAG + b" " in b)
    if IMAP_TAG + b" OK" not in reply:
        raise ConnectionError(f"STARTTLS rechazado: {reply[:80]!r}")


def _fetch_not_after(host: str, port: int, mode: str, stype: str, timeout: int) -> dt.datetime:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # solo interesa leer la vigencia, no validar la cadena
    _offer_all_groups(ctx)
    with _connect(host, port, timeout) as sock:
        sock.settimeout(timeout)
        if mode == "starttls":
            (_smtp_starttls if stype == "smtp" else _imap_starttls)(sock)
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise CertCheckError("el servidor no presentó certificado")
    return _not_after_from_der(der)


def _brief(exc: Exception) -> str:
    text = " ".join(str(exc).split()) or type(exc).__name__
    return text[:140]


def check_server(site: str, stype: str, timeout: int):
    problems = []
    for port, mode in ENDPOINTS[stype]:
        try:
            return port, mode, _fetch_not_after(site, port, mode, stype, timeout)
        except Exception as exc:  # cualquier fallo de red/TLS: probar el siguiente puerto
            problems.append(f"puerto {port} ({mode}): {_brief(exc)}")
    raise CertCheckError("; ".join(problems) or "sin detalle")


def _not_after_from_der(der: bytes) -> dt.datetime:
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, tmp = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(pem)
        try:
            info = ssl._ssl._test_decode_cert(tmp)
        except (OSError, ValueError) as exc:
            raise CertCheckError(f"no se pudo interpretar el certificado: {_brief(exc)}") from exc
    finally:
        os.unlink(tmp)
    value = info.get("notAfter")
    if not value:
        raise CertCheckError("el certificado no indica fecha de caducidad (notAfter)")
    try:
        return _parse_asn1_time(value)
    except ValueError as exc:
        raise CertCheckError(str(exc)) from exc


def _parse_asn1_time(value: str) -> dt.datetime:
    match = _NOT_AFTER_RE.match(value.strip())
    if not match:
        raise ValueError(f"no se puede interpretar la fecha de caducidad del certificado: '{value}'")
    mon, day, hour, minute, sec, year = match.groups()
    month = _MONTHS.get(mon.lower())
    if month is None:
        raise ValueError(f"mes desconocido en la fecha de caducidad: '{value}'")
    return dt.datetime(int(year), month, int(day), int(hour), int(minute), int(sec), tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Lectura mínima de certificados X.509 (DER)
# ---------------------------------------------------------------------------

_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
_CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}
# OID de algoritmo de firma -> hash (None: el algoritmo no usa un hash separado)
_SIG_HASHES = {
    "1.2.840.113549.1.1.4": "MD5",
    "1.2.840.113549.1.1.5": "SHA-1",
    "1.2.840.113549.1.1.11": "SHA-256",
    "1.2.840.113549.1.1.12": "SHA-384",
    "1.2.840.113549.1.1.13": "SHA-512",
    "1.2.840.10045.4.1": "SHA-1",
    "1.2.840.10045.4.3.2": "SHA-256",
    "1.2.840.10045.4.3.3": "SHA-384",
    "1.2.840.10045.4.3.4": "SHA-512",
    "1.3.101.112": None,
    "1.3.101.113": None,
    "2.16.840.1.101.3.4.3.17": None,
    "2.16.840.1.101.3.4.3.18": None,
    "2.16.840.1.101.3.4.3.19": None,
}
_PSS_OID = "1.2.840.113549.1.1.10"
_PSS_HASHES = {
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
}


@dataclasses.dataclass
class CertInfo:
    key: str                  # RSA, EC, Ed25519, ML-DSA-87...
    curve: Optional[str]
    bits: Optional[int]       # solo RSA
    sig_hash: Optional[str]   # "?" si el algoritmo de firma no se reconoce
    name: str                 # CN (u O) del sujeto
    self_issued: bool

    @property
    def key_label(self) -> str:
        if self.key == "EC":
            return f"ECDSA {self.curve}"
        if self.key == "RSA":
            return f"RSA {self.bits}"
        return self.key


def _tlv(data: bytes, pos: int):
    """Devuelve (etiqueta, inicio del contenido, fin) del elemento DER en pos."""
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        size = length & 0x7F
        length = int.from_bytes(data[pos:pos + size], "big")
        pos += size
    if pos + length > len(data):
        raise ValueError("DER truncado")
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int):
    out = []
    while start < end:
        tag, body, stop = _tlv(data, start)
        out.append((tag, body, stop, start))
        start = stop
    return out


def _oid(raw: bytes) -> str:
    values, acc = [], 0
    for byte in raw:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            values.append(acc)
            acc = 0
    first = min(values[0] // 40, 2)
    return ".".join(str(v) for v in [first, values[0] - 40 * first] + values[1:])


def _name_text(data: bytes, start: int, end: int) -> str:
    found = {}
    for _, b, e, _ in _children(data, start, end):
        for _, b2, e2, _ in _children(data, b, e):
            attr = _children(data, b2, e2)
            found[_oid(data[attr[0][1]:attr[0][2]])] = data[attr[1][1]:attr[1][2]].decode("utf-8", "replace")
    return found.get("2.5.4.3") or found.get("2.5.4.10") or "(sin nombre)"


def parse_certificate(der: bytes) -> CertInfo:
    _, body, end = _tlv(der, 0)
    tbs, sig_alg = _children(der, body, end)[:2]
    fields = _children(der, tbs[1], tbs[2])
    if fields[0][0] == 0xA0:  # versión explícita
        fields = fields[1:]
    issuer, subject, spki = fields[2], fields[4], fields[5]

    algorithm, bitstring = _children(der, spki[1], spki[2])[:2]
    alg = _children(der, algorithm[1], algorithm[2])
    key_oid = _oid(der[alg[0][1]:alg[0][2]])
    key = _KEY_OIDS.get(key_oid, key_oid)
    curve = bits = None
    if key == "EC":
        curve_oid = _oid(der[alg[1][1]:alg[1][2]])
        curve = _CURVE_OIDS.get(curve_oid, curve_oid)
    elif key == "RSA":
        _, seq, seq_end = _tlv(der, bitstring[1] + 1)  # +1: octeto de bits sin usar
        modulus = _children(der, seq, seq_end)[0]
        bits = int.from_bytes(der[modulus[1]:modulus[2]], "big").bit_length()

    sig = _children(der, sig_alg[1], sig_alg[2])
    sig_oid = _oid(der[sig[0][1]:sig[0][2]])
    if sig_oid == _PSS_OID:
        sig_hash = "SHA-1"  # valor por defecto de RSASSA-PSS
        if len(sig) > 1:
            for tag, b, e, _ in _children(der, sig[1][1], sig[1][2]):
                if tag == 0xA0:
                    inner = _children(der, b, e)[0]
                    first = _children(der, inner[1], inner[2])[0]
                    sig_hash = _PSS_HASHES.get(_oid(der[first[1]:first[2]]), "?")
    else:
        sig_hash = _SIG_HASHES.get(sig_oid, "?")

    return CertInfo(
        key=key, curve=curve, bits=bits, sig_hash=sig_hash,
        name=_name_text(der, subject[1], subject[2]),
        self_issued=der[issuer[3]:issuer[2]] == der[subject[3]:subject[2]],
    )


# ---------------------------------------------------------------------------
# Sondeos TLS
# ---------------------------------------------------------------------------

# Motivos de error que indican que es el servidor quien rechaza lo ofrecido.
_REJECT_MARKERS = (
    "ALERT", "HANDSHAKE_FAILURE", "WRONG_CURVE", "UNSUPPORTED_PROTOCOL",
    "WRONG_SSL_VERSION", "WRONG_VERSION_NUMBER", "NO_SHARED",
)
# Grupos clásicos no CNSA (curvas distintas de P-384/P-521 y DH < 3072 bits).
_NON_CNSA_GROUPS = ("x25519", "secp256r1", "x448", "ffdhe2048")
_CNSA2_GROUPS = ("SecP384r1MLKEM1024", "MLKEM1024")
_OTHER_PQC_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768")


def _open_socket(host: str, port: int, mode: str, stype: str, timeout: int) -> socket.socket:
    sock = _connect(host, port, timeout)
    try:
        sock.settimeout(timeout)
        if mode == "starttls":
            (_smtp_starttls if stype == "smtp" else _imap_starttls)(sock)
    except BaseException:
        sock.close()
        raise
    return sock


def _server_alive(target, timeout: int) -> bool:
    """Handshake de control: distingue un rechazo sin alerta de un fallo o bloqueo de red."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    _offer_all_groups(ctx)
    try:
        with _open_socket(*target, timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=target[0]):
                return True
    except (OSError, ConnectionError):
        return False


def _probe12(target, timeout: int, ciphers: str):
    """Intenta un handshake TLS 1.2 ofreciendo solo esos cifrados.

    Devuelve (True, None, cifrado) si el servidor lo acepta, (False, None, None)
    si lo rechaza y (None, None, None) si no se ha podido comprobar.
    """
    unknown = (None, None, None)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(ciphers)
    except (ValueError, ssl.SSLError):
        return unknown  # este OpenSSL no sabe ofrecer lo pedido
    host = target[0]
    try:
        with _open_socket(*target, timeout) as sock:
            try:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    return True, None, tls.cipher()[0]
            except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
                # Algunos servidores (p. ej. Dovecot) rechazan cerrando sin enviar alerta
                return (False, None, None) if _server_alive(target, timeout) else unknown
            except ssl.SSLError as exc:
                reason = f"{exc.reason or ''} {exc}".upper().replace(" ", "_")
                if any(marker in reason for marker in _REJECT_MARKERS):
                    return False, None, None
                return unknown
    except (OSError, ConnectionError):
        return unknown


def _legacy_client_hello(host: str, minor: int) -> bytes:
    """ClientHello TLS 1.0 (minor=1) o 1.1 (minor=2) construido a mano."""
    def vec(data: bytes, size: int = 2) -> bytes:
        return len(data).to_bytes(size, "big") + data

    def ext(code: int, data: bytes) -> bytes:
        return code.to_bytes(2, "big") + vec(data)

    version = bytes((3, minor))
    suites = bytes.fromhex("c014c013c00ac009003900330035002f000a")
    name = host.encode("idna")
    extensions = (
        ext(0, vec(b"\x00" + vec(name)))
        + ext(10, vec(bytes.fromhex("001d001700180019")))
        + ext(11, vec(b"\x00", 1))
        + ext(0xFF01, b"\x00")
    )
    body = version + os.urandom(32) + vec(b"", 1) + vec(suites) + vec(b"\x00", 1) + vec(extensions)
    handshake = b"\x01" + vec(body, 3)
    return b"\x16\x03\x01" + vec(handshake)


def _probe_legacy(target, timeout: int, minor: int) -> Optional[bool]:
    """True: el servidor acepta esa versión antigua; False: la rechaza; None: no se sabe."""
    try:
        with _open_socket(*target, timeout) as sock:
            hello = _legacy_client_hello(target[0], minor)
            try:
                sock.sendall(hello)
                reply = _read_until(sock, lambda b: len(b) >= 11)
            except (ConnectionResetError, BrokenPipeError):
                reply = b""
    except (OSError, ConnectionError, UnicodeError):
        return None
    if not reply:  # cierre sin alerta
        return False if _server_alive(target, timeout) else None
    if reply[:1] == b"\x15":  # alerta
        return False
    if len(reply) >= 11 and reply[0] == 0x16 and reply[5] == 0x02:  # ServerHello
        return reply[9:11] == bytes((3, minor))
    return None


# ---------------------------------------------------------------------------
# Sondeo TLS 1.3 con ClientHello propio
# ---------------------------------------------------------------------------
# Basta leer el ServerHello (o HelloRetryRequest), que viaja en claro, así que no
# depende de la versión de Python ni de que el OpenSSL local conozca ML-KEM.

_GROUP_IDS = {
    "secp256r1": 23, "secp384r1": 24, "secp521r1": 25, "x25519": 29, "x448": 30,
    "ffdhe2048": 256, "ffdhe3072": 257, "MLKEM1024": 514,
    "SecP256r1MLKEM768": 4587, "X25519MLKEM768": 4588, "SecP384r1MLKEM1024": 4589,
}
_SUITE_IDS = {
    "TLS_AES_256_GCM_SHA384": 0x1302,
    "TLS_CHACHA20_POLY1305_SHA256": 0x1303,
    "TLS_AES_128_GCM_SHA256": 0x1301,
}
_SIGNATURE_IDS = (0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808,
                  0x0809, 0x080A, 0x080B, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601)


def _vec(data: bytes, size: int = 2) -> bytes:
    return len(data).to_bytes(size, "big") + data


def _u16(*values) -> bytes:
    return b"".join(v.to_bytes(2, "big") for v in values)


def _tls13_client_hello(host: str, groups, suites, shares) -> bytes:
    def ext(code: int, data: bytes) -> bytes:
        return _u16(code) + _vec(data)

    entries = b""
    for name in shares:
        # Claves públicas de relleno: el handshake nunca llega a completarse
        key = os.urandom(32) if name == "x25519" else bytes(1184) + os.urandom(32)  # X25519MLKEM768
        entries += _u16(_GROUP_IDS[name]) + _vec(key)
    extensions = b""
    if not re.match(r"^[0-9.]+$|:", host):  # SNI no admite direcciones IP
        extensions += ext(0, _vec(b"\x00" + _vec(host.encode("idna"))))
    extensions += (
        ext(10, _vec(_u16(*(_GROUP_IDS[g] for g in groups))))
        + ext(13, _vec(_u16(*_SIGNATURE_IDS)))
        + ext(43, _vec(_u16(0x0304), 1))
        + ext(45, _vec(b"\x01", 1))
        + ext(51, _vec(entries))
    )
    body = (_u16(0x0303) + os.urandom(32) + _vec(os.urandom(32), 1)
            + _vec(_u16(*(_SUITE_IDS[c] for c in suites))) + _vec(b"\x00", 1) + _vec(extensions))
    return b"\x16\x03\x01" + _vec(b"\x01" + _vec(body, 3))


def _parse_server_hello(message: bytes):
    """(es TLS 1.3, grupo, cifrado) a partir del cuerpo de un ServerHello/HelloRetryRequest."""
    pos = 2 + 32
    pos += 1 + message[pos]
    suite = int.from_bytes(message[pos:pos + 2], "big")
    pos += 3
    end = pos + 2 + int.from_bytes(message[pos:pos + 2], "big")
    pos += 2
    tls13, group = False, None
    while pos + 4 <= end:
        code = int.from_bytes(message[pos:pos + 2], "big")
        size = int.from_bytes(message[pos + 2:pos + 4], "big")
        data = message[pos + 4:pos + 4 + size]
        if code == 43:
            tls13 = data == b"\x03\x04"
        elif code == 51:
            number = int.from_bytes(data[:2], "big")
            group = next((n for n, i in _GROUP_IDS.items() if i == number), str(number))
        pos += 4 + size
    cipher = next((n for n, i in _SUITE_IDS.items() if i == suite), hex(suite))
    return tls13, group, cipher


def _probe13(target, timeout: int, groups, suites=tuple(_SUITE_IDS), shares=()):
    """Ofrece solo lo indicado en TLS 1.3.

    Devuelve (True, grupo, cifrado) si el servidor lo acepta, (False, None, None)
    si lo rechaza y (None, None, None) si no se ha podido comprobar.
    """
    unknown, rejected = (None, None, None), (False, None, None)
    try:
        with _open_socket(*target, timeout) as sock:
            buf, handshake = bytearray(), bytearray()
            try:
                sock.sendall(_tls13_client_hello(target[0], groups, suites, shares))
                while True:
                    header = _recv_exact(sock, buf, 5)
                    record = _recv_exact(sock, buf, int.from_bytes(header[3:5], "big"))
                    if header[0] == 0x15:  # alerta
                        return rejected
                    if header[0] != 0x16:
                        return unknown
                    handshake += record
                    if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(handshake[1:4], "big"):
                        break
                    if len(handshake) > 65536:
                        return unknown
            except socket.timeout:
                return unknown
            except (ConnectionError, OSError):  # cierre sin alerta (p. ej. Dovecot)
                return rejected if _server_alive(target, timeout) else unknown
    except (OSError, ConnectionError, UnicodeError):
        return unknown
    if handshake[0] != 0x02:
        return unknown
    try:
        tls13, group, cipher = _parse_server_hello(bytes(handshake[4:]))
    except IndexError:
        return unknown
    return (True, group, cipher) if tls13 else rejected


_CA_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",                  # Debian, Ubuntu, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",                    # RHEL y derivadas
    "/etc/ssl/cert.pem",                                   # macOS, BSD
)


def _chain_from(tls, verified: bool):
    """Cadena DER de la conexión, o None si este Python no permite leerla."""
    name = "get_verified_chain" if verified else "get_unverified_chain"
    if hasattr(tls, name):  # Python 3.13+
        return list(getattr(tls, name)())
    # Python 3.10-3.12: el mismo método existe, pero sin interfaz pública
    try:
        getter = getattr(tls._sslobj, name)
        return [cert.public_bytes(_ssl.ENCODING_DER) for cert in getter() or []]
    except (AttributeError, TypeError, ValueError):
        return None  # sin cadena: se analiza al menos el certificado del servidor


def fetch_chain(target, timeout: int, ca_file: Optional[str]):
    """Devuelve (cadena DER, verificada, versión, cifrado).

    Si la cadena valida contra las raíces de confianza se devuelve completa
    (incluida la raíz); si no, la enviada por el servidor (o solo la hoja).
    """
    host = target[0]
    for verify in (True, False):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        _offer_all_groups(ctx)
        if verify:
            ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
            path = ca_file or next((p for p in _CA_BUNDLES if os.path.exists(p)), None)
            if path:
                ctx.load_verify_locations(cafile=path)
        else:
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with _open_socket(*target, timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    chain, verified = _chain_from(tls, verify), verify
                    if not chain:
                        chain, verified = [tls.getpeercert(binary_form=True)], False
                    return chain, verified, tls.version(), tls.cipher()[0]
        except ssl.SSLCertVerificationError:
            continue
    raise CertCheckError("no se pudo obtener la cadena de certificados")


# ---------------------------------------------------------------------------
# Evaluación: Chrome (CA P-256) y recomendaciones NSA
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Finding:
    level: str  # pass | fail | warn | unknown
    area: str
    text: str


@dataclasses.dataclass
class Analysis:
    chrome: str = "unknown"  # affected | safe | unknown
    chrome_text: str = "no comprobado"
    chrome_applies: bool = True  # False fuera de web: Chrome no se usa para el correo ni SSH
    findings: list = dataclasses.field(default_factory=list)

    def count(self, level: str) -> int:
        return sum(1 for f in self.findings if f.level == level)


def assess_chrome(certs, verified: bool, limit: dt.date):
    cas = certs[1:]
    bad = [c for c in cas if c.key == "EC" and c.curve == "P-256"]
    date = f"{limit:%d/%m/%Y}"
    if bad:
        names = ", ".join(f"«{c.name}»" for c in bad)
        return "affected", (f"CA con clave ECDSA P-256 en la cadena ({names}): Chrome prevé no confiar en ella "
                            f"desde el {date}. Renovar no basta si la emite la misma jerarquía: hace falta "
                            "un certificado de una CA que no use P-256")
    if not verified or not cas:
        return "unknown", ("no se ha podido validar la cadena completa hasta la raíz, "
                           "así que no se puede descartar una CA ECDSA P-256")
    path = " → ".join(f"{c.name} [{c.key_label}]" for c in cas)
    return "safe", f"ninguna CA de la cadena usa ECDSA P-256 ({path})"


def _strong_key(cert: CertInfo) -> bool:
    if cert.key == "RSA":
        return cert.bits >= 3072
    if cert.key == "EC":
        return cert.curve in ("P-384", "P-521")
    return cert.key == "ML-DSA-87"


def _key_level(cert: CertInfo) -> str:
    """pass: cumple CNSA; warn: sólida pero no CNSA; fail: insuficiente o desconocida."""
    if _strong_key(cert):
        return "pass"
    sound = (cert.key == "RSA" and cert.bits >= 2048
             or cert.key == "EC" and cert.curve == "P-256"
             or cert.key in ("Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65"))
    return "warn" if sound else "fail"


def assess_certificates(certs, verified: bool):
    out = []
    leaf = certs[0]
    notes = {"pass": "", "warn": " (sólida hoy, pero CNSA pide RSA ≥ 3072 o ECDSA P-384/P-521)",
             "fail": " (insuficiente)"}
    level = _key_level(leaf)
    out.append(Finding(level, "Certificado", f"clave del servidor {leaf.key_label}{notes[level]}"))
    root = certs[-1] if len(certs) > 1 and certs[-1].self_issued else None
    intermediates = certs[1:-1] if root else certs[1:]
    weak = [c for c in intermediates if not _strong_key(c)]
    if weak:
        level = "fail" if any(_key_level(c) == "fail" for c in weak) else "warn"
        out.append(Finding(level, "CA intermedia",
                           "; ".join(f"{c.name}: {c.key_label}" for c in weak) + notes[level]))
    elif intermediates:
        out.append(Finding("pass", "CA intermedia", "claves de las intermedias conformes a CNSA"))
    if root is None or not verified:
        out.append(Finding("unknown", "Raíz", "no se ha podido obtener la raíz de confianza"))
    elif _strong_key(root):
        out.append(Finding("pass", "Raíz", f"{root.name}: {root.key_label}"))
    else:
        level = _key_level(root)
        out.append(Finding(level, "Raíz", f"{root.name}: {root.key_label}{notes[level]}"))

    signed = certs[:-1] if root else certs  # la autofirma de la raíz no se evalúa
    hashes = {c.sig_hash for c in signed}
    bad = sorted(h for h in hashes if h in ("MD5", "SHA-1"))
    if bad:
        out.append(Finding("fail", "Firmas", f"firmas de la cadena con {', '.join(bad)} (roto)"))
    elif "?" in hashes:
        out.append(Finding("unknown", "Firmas", "algoritmo de firma no reconocido en la cadena"))
    elif "SHA-256" in hashes:
        out.append(Finding("warn", "Firmas", "firmas de la cadena con SHA-256 (sólido, pero CNSA pide SHA-384/512)"))
    else:
        out.append(Finding("pass", "Firmas", "firmas de la cadena con algoritmos admitidos"))

    if leaf.key == "ML-DSA-87":
        out.append(Finding("pass", "Certificado PQC", "el certificado usa ML-DSA-87"))
    else:
        out.append(Finding("warn", "Certificado PQC", f"sin autenticación post-cuántica CNSA 2.0 (ML-DSA-87); "
                                                      f"la clave es {leaf.key_label}"))
    return out


# El híbrido solo se atribuye a Chrome en web; en correo se informa sin mencionarlo.
_HYBRID_AREAS = ("Chrome: híbrido", "Híbrido X25519MLKEM768")


def assess_negotiated(version: str, cipher: str, group: Optional[str], findings: list):
    """Fallos de lo que el servidor *elige* ante un cliente que prefiere lo más fuerte."""
    out = []
    pqc_offered = any((f.area == "Intercambio PQC" and f.level in ("pass", "warn"))
                      or (f.area in _HYBRID_AREAS and f.level == "pass") for f in findings)
    if group and pqc_offered and "MLKEM" not in group.upper():
        out.append(Finding("fail", "Preferencia PQC",
                           f"admite ML-KEM pero elige {group} aunque el cliente prefiera PQC"))
    if "AES_256_GCM" not in cipher and "AES256-GCM" not in cipher:
        out.append(Finding("fail", "Cifrado elegido", f"negocia {cipher} en lugar de AES-256-GCM"))
    detail = f"{version}, {cipher}" + (f", grupo {group}" if group else "")
    out.append(Finding("pass" if version == "TLSv1.3" else "warn", "Negociado", detail))
    return out


def assess_tls(target, timeout: int):
    out = []
    web = target[3] == "web"
    hybrid_area = _HYBRID_AREAS[0 if web else 1]
    every = tuple(_GROUP_IDS)

    has13 = _probe13(target, timeout, every)[0]
    out.append({
        True: Finding("pass", "TLS 1.3", "disponible"),
        False: Finding("fail", "TLS 1.3", "no disponible; actualizar o incluir en el plan de mitigación"),
        None: Finding("unknown", "TLS 1.3", "no se pudo comprobar"),
    }[has13])

    legacy = {name: _probe_legacy(target, timeout, minor) for name, minor in (("1.0", 1), ("1.1", 2))}
    accepted = [name for name, result in legacy.items() if result]
    if accepted:
        out.append(Finding("fail", "TLS antiguo", f"acepta TLS {' y '.join(accepted)}; desactivar"))
    elif None in legacy.values():
        out.append(Finding("unknown", "TLS antiguo", "no se pudo comprobar TLS 1.0/1.1"))
    else:
        out.append(Finding("pass", "TLS antiguo", "rechaza TLS 1.0 y 1.1"))

    # Ofreciendo un solo grupo sin clave, el servidor responde pidiéndola (si lo admite)
    def accepts(name):
        accepted, group, _ = _probe13(target, timeout, (name,))
        if accepted:
            return True if group == name else None
        return accepted

    # Intercambio de claves post-cuántico
    def offered(names):
        results = {g: accepts(g) for g in names}
        return [g for g, r in results.items() if r], [g for g, r in results.items() if r is None]

    if has13 is False:
        out.append(Finding("fail", "Intercambio PQC", "imposible sin TLS 1.3"))
    else:
        cnsa2, unk1 = offered(_CNSA2_GROUPS)
        other, unk2 = offered(_OTHER_PQC_GROUPS)
        if cnsa2:
            out.append(Finding("pass", "Intercambio PQC", f"ML-KEM-1024 disponible ({', '.join(cnsa2)})"))
        elif unk1:
            out.append(Finding("unknown", "Intercambio PQC", f"no se pudo comprobar {', '.join(unk1)}"))
        elif other:
            out.append(Finding("warn", "Intercambio PQC",
                               f"híbrido activo ({', '.join(other)}), pero sin ML-KEM-1024 (CNSA 2.0)"))
        elif unk2:
            out.append(Finding("unknown", "Intercambio PQC", "no se pudo comprobar"))
        else:
            out.append(Finding("fail", "Intercambio PQC", "no ofrece ningún grupo ML-KEM"))
        if "X25519MLKEM768" in other:
            out.append(Finding("pass", hybrid_area, "admite X25519MLKEM768"))
        elif "X25519MLKEM768" in unk2:
            out.append(Finding("unknown", hybrid_area, "no se pudo comprobar X25519MLKEM768"))
        elif web:
            out.append(Finding("warn", hybrid_area, "no admite X25519MLKEM768 (recomendado por Chrome)"))

    # Grupos clásicos: solo en TLS 1.3. En TLS 1.2 la lista de grupos también limita la curva
    # del certificado ECDSA y el servidor puede recurrir a DHE/RSA: el resultado engañaría.
    why = "" if has13 else " (solo se puede comprobar con TLS 1.3)"
    results = {g: accepts(g) if has13 else None for g in _NON_CNSA_GROUPS}
    weak = [g for g, r in results.items() if r]
    if weak:
        out.append(Finding("warn", "Grupos clásicos",
                           f"admite además {', '.join(weak)}. La NSA pide retirarlos en sistemas de seguridad "
                           "nacional; es aviso porque quien elige es el cliente"))
    elif None in results.values():
        out.append(Finding("unknown", "Grupos clásicos", "no se pudieron comprobar" + why))
    else:
        out.append(Finding("pass", "Grupos clásicos", f"rechaza {', '.join(_NON_CNSA_GROUPS)}"))

    p384 = accepts("secp384r1") if has13 else None
    out.append({
        True: Finding("pass", "P-384", "admite P-384 (CNSA 1.0)"),
        False: Finding("warn", "P-384", "no admite P-384 (CNSA 1.0)"),
        None: Finding("unknown", "P-384", "no se pudo comprobar P-384" + why),
    }[p384])

    # Cifrados: se ofrece solo lo que NO es AES-256-GCM
    checks = []
    if has13 is not False:
        checks.append(("1.3", _probe13(target, timeout, every,
                                       suites=("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"))))
    has12 = _probe12(target, timeout, "ALL:!aNULL:!eNULL:@SECLEVEL=0")[0]
    if has12 is not False:
        checks.append(("1.2", _probe12(target, timeout, "ALL:!AESGCM+AES256:!aNULL:!eNULL:@SECLEVEL=0")))
    weak = [f"TLS {version} ({result[2]})" for version, result in checks if result[0]]
    if weak:
        out.append(Finding("warn", "Cifrados", f"admite además cifrados distintos de AES-256-GCM: {', '.join(weak)}"))
    elif any(result[0] is None for _, result in checks):
        out.append(Finding("unknown", "Cifrados", "no se pudieron comprobar todos"))
    else:
        out.append(Finding("pass", "Cifrados", "solo acepta AES-256-GCM"))
    return out


def analyze(site: str, stype: str, port: int, mode: str, timeout: int, opts: dict) -> Analysis:
    target = (site, port, mode, stype)
    web = stype == "web"
    result = Analysis() if web else Analysis(chrome="na", chrome_text="", chrome_applies=False)
    negotiated = None
    try:
        chain, verified, version, cipher = fetch_chain(target, timeout, opts.get("caFile"))
        certs = [parse_certificate(der) for der in chain]
        if web:
            result.chrome, result.chrome_text = assess_chrome(certs, verified, opts["chromeDate"])
        result.findings.extend(assess_certificates(certs, verified))
        leaf = certs[0]
        if web and leaf.key == "EC" and leaf.curve == "P-256":
            result.findings.append(Finding("warn", "Chrome: clave", "Chrome recomienda abandonar ECDSA P-256 "
                                                                    "también en la clave del servidor"))
        if version != "TLSv1.3":
            negotiated = (version, cipher, None)
    except Exception as exc:  # el análisis nunca debe impedir informar de la caducidad
        result.findings.append(Finding("unknown", "Certificado", f"no se pudo analizar: {_brief(exc)}"))
    try:
        result.findings.extend(assess_tls(target, timeout))
    except Exception as exc:
        result.findings.append(Finding("unknown", "TLS", f"no se pudo analizar: {_brief(exc)}"))
    # lo que elige ante un cliente que prefiere PQC (no depende del OpenSSL local)
    accepted, group, cipher = _probe13(target, timeout, _PQC_FIRST_GROUPS, shares=_BROWSER_SHARES)
    if accepted:
        negotiated = ("TLSv1.3", cipher, group)
    if negotiated:
        result.findings.extend(assess_negotiated(*negotiated, result.findings))
    else:
        result.findings.append(Finding("unknown", "Negociado", "no se pudo comprobar qué elige el servidor"))
    return result


def evaluate_site(site: str, stype: str, timeout: int, warn_days: int,
                  opts: Optional[dict] = None) -> SiteStatus:
    if stype not in ENDPOINTS:
        return SiteStatus(site, stype, "error", error=f"tipo de servidor desconocido: '{stype}'")
    try:
        port, mode, expiry = check_server(site, stype, timeout)
    except CertCheckError as exc:
        return SiteStatus(site, stype, "error", error=_brief(exc))
    days = days_remaining(expiry)
    st = SiteStatus(site, stype, classify(days, warn_days), days=days, expiry=expiry, port=port, mode=mode)
    if opts and opts["enabled"] and (stype == "web" or opts["mail"]):
        st.analysis = analyze(site, stype, port, mode, timeout, opts)
    return st


# ---------------------------------------------------------------------------
# SSH: algoritmos ofrecidos (KEXINIT) y métodos de autenticación
# ---------------------------------------------------------------------------

SSH_PORT_DEFAULT = 22
SSH_USER_DEFAULT = "certcheck"
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
_PASSWORD_METHODS = ("password", "keyboard-interactive")


def _recv_exact(sock: socket.socket, buf: bytearray, size: int) -> bytes:
    while len(buf) < size:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("el servidor cerró la conexión")
        buf += chunk
    out = bytes(buf[:size])
    del buf[:size]
    return out


def read_ssh_kexinit(host: str, port: int, timeout: int):
    """Devuelve (saludo, listas) leyendo el KEXINIT, que viaja en claro."""
    with _connect(host, port, timeout) as sock:
        sock.settimeout(timeout)
        buf = bytearray()
        for _ in range(50):  # antes del saludo puede haber líneas informativas
            while b"\n" not in buf:
                if len(buf) > 8192:
                    raise ConnectionError("saludo SSH demasiado largo")
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("el servidor cerró la conexión sin saludo SSH")
                buf += chunk
            line, _, rest = bytes(buf).partition(b"\n")
            buf = bytearray(rest)
            if line.startswith(b"SSH-"):
                break
        else:
            raise ConnectionError("no es un servidor SSH")
        banner = line.strip().decode("ascii", "replace")
        sock.sendall(b"SSH-2.0-certcheck\r\n")
        length = int.from_bytes(_recv_exact(sock, buf, 4), "big")
        if not 2 <= length <= 262144:
            raise ConnectionError("paquete SSH no válido")
        packet = _recv_exact(sock, buf, length)
    payload = packet[1:length - packet[0]]
    if payload[:1] != b"\x14":  # SSH_MSG_KEXINIT
        raise ConnectionError("el servidor no envió KEXINIT")
    pos, lists = 17, []
    for _ in range(8):
        size = int.from_bytes(payload[pos:pos + 4], "big")
        raw = payload[pos + 4:pos + 4 + size].decode("ascii", "replace")
        lists.append([x for x in raw.split(",") if x])
        pos += 4 + size
    names = ("kex", "hostkey", "ciphers_in", "ciphers", "macs_in", "macs")
    data = dict(zip(names, lists))
    data["ciphers"] = list(dict.fromkeys(data["ciphers_in"] + data["ciphers"]))
    data["macs"] = list(dict.fromkeys(data["macs_in"] + data["macs"]))
    return banner, data


def ssh_auth_methods(host: str, port: int, user: str, timeout: int):
    """Pregunta qué métodos de autenticación anuncia el servidor, sin intentar ninguno.

    Devuelve (métodos, error): lista vacía si deja entrar sin autenticación;
    None y el motivo si no se ha podido averiguar.
    """
    options = (
        "BatchMode=yes", "PreferredAuthentications=none", "PubkeyAuthentication=no",
        "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "IdentityAgent=none",
        "ControlMaster=no", "ControlPath=none", "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null", "GlobalKnownHostsFile=/dev/null",
        "LogLevel=ERROR", f"ConnectTimeout={timeout}",
        # solo para este sondeo: poder preguntar también a servidores antiguos
        "KexAlgorithms=+diffie-hellman-group14-sha1", "HostKeyAlgorithms=+ssh-rsa",
    )
    cmd = ["ssh", "-F", "/dev/null", "-n", "-T"]  # -F: ignora la configuración del usuario
    for option in options:
        cmd += ["-o", option]
    cmd += ["-p", str(port), "-l", user, "--", host, "true"]
    try:
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=dict(os.environ, LC_ALL="C")) as proc:
            try:
                cancel = getattr(current, "cancel", None)
                if cancel:
                    cancel.watch(proc=proc)
                _, errors = proc.communicate(timeout=timeout + 10)
            except BaseException:
                proc.kill()
                raise
    except FileNotFoundError:
        return None, "no se encuentra el cliente ssh"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, _brief(exc)
    stderr = errors.decode("utf-8", "replace")
    found = re.findall(r"Permission denied \(([a-z0-9@.,_-]+)\)", stderr)
    if found:
        return found[-1].split(","), None
    if proc.returncode == 0:
        return [], None
    lines = stderr.strip().splitlines()
    return None, (lines[-1] if lines else f"ssh terminó con código {proc.returncode}")[:140]


def judge_ssh_auth(methods, error):
    """(estado, resumen) según los métodos anunciados."""
    if methods is None:
        return "warn", f"autenticación sin comprobar: {error}"
    if not methods:
        return "ko", "permite entrar SIN autenticación"
    listed = ", ".join(methods)
    if any(m in _PASSWORD_METHODS for m in methods):
        return "ko", f"permite contraseña ({listed})"
    if methods == ["publickey"]:
        return "ok", "solo clave pública"
    return "warn", f"admite métodos distintos de la clave pública ({listed})"


def assess_ssh(banner: str, algs: dict) -> Analysis:
    """Mismo criterio que en TLS: no ofrecer PQC o aceptar algo roto es fallo; ofrecer
    además algoritmos clásicos sólidos es aviso, porque en SSH elige el cliente."""
    result = Analysis(chrome="na", chrome_text="", chrome_applies=False)
    out = result.findings
    # marcadores del protocolo, no algoritmos
    kex = [k for k in algs["kex"] if not k.startswith(("ext-info-", "kex-strict-"))]
    pqc = [k for k in kex if "mlkem" in k or "sntrup" in k]
    classic = [k for k in kex if k not in pqc]
    if not pqc:
        out.append(Finding("fail", "Intercambio PQC", "no ofrece ningún intercambio post-cuántico"))
    elif any("mlkem1024" in k for k in pqc):
        out.append(Finding("pass", "Intercambio PQC", f"ofrece ML-KEM-1024 ({', '.join(pqc)})"))
    else:
        out.append(Finding("warn", "Intercambio PQC",
                           f"ofrece {', '.join(pqc)}, pero no ML-KEM-1024 (CNSA 2.0)"))
    if classic:
        out.append(Finding("warn", "Intercambio clásico",
                           f"ofrece además {', '.join(classic)}; quien elige es el cliente"))

    def broken(area, names, test):
        bad = [n for n in names if test(n)]
        if bad:
            out.append(Finding("fail", area, f"algoritmos obsoletos: {', '.join(bad)}"))

    broken("Intercambio obsoleto", kex, lambda n: n.endswith("-sha1") or "group1-" in n)
    broken("Clave de host obsoleta", algs["hostkey"], lambda n: n.startswith(("ssh-dss", "ssh-rsa")))
    broken("Cifrado obsoleto", algs["ciphers"], lambda n: "-cbc" in n or n.startswith(("arcfour", "3des")))
    broken("MAC obsoleto", algs["macs"], lambda n: n.startswith("hmac-md5"))
    # HMAC-SHA1 no está roto: solo es fallo si no hay ninguna alternativa mejor
    modern = (any(m.startswith(("hmac-sha2-", "umac-128")) for m in algs["macs"])
              or any("-gcm" in c or "poly1305" in c for c in algs["ciphers"]))
    old_macs = [m for m in algs["macs"] if m.startswith(("hmac-sha1", "umac-64"))]
    if not modern:
        out.append(Finding("fail", "MAC", "no ofrece ningún MAC SHA-2 ni cifrado autenticado"))
    elif old_macs:
        out.append(Finding("warn", "MAC", f"ofrece además {', '.join(old_macs)}; quien elige es el cliente"))

    strong = [c for c in algs["ciphers"] if c.startswith(("aes256-gcm", "AEAD_AES_256_GCM"))]
    others = [c for c in algs["ciphers"] if c not in strong]
    if not strong:
        out.append(Finding("fail", "Cifrados", "no ofrece AES-256-GCM"))
    elif others:
        out.append(Finding("warn", "Cifrados", f"ofrece además {', '.join(others)}"))
    else:
        out.append(Finding("pass", "Cifrados", "solo AES-256-GCM"))

    if any("mldsa87" in h or "mldsa-87" in h for h in algs["hostkey"]):
        out.append(Finding("pass", "Clave de host PQC", "ofrece ML-DSA-87"))
    else:
        out.append(Finding("warn", "Clave de host PQC",
                           f"sin ML-DSA-87; ofrece {', '.join(algs['hostkey'])}"))
    if not banner.startswith("SSH-2.0-"):
        out.append(Finding("fail", "Protocolo", f"admite SSH 1 ({banner})"))
    out.append(Finding("pass", "Servidor", banner))
    return result


def evaluate_ssh(site: str, entry: dict, timeout: int, opts: dict) -> SiteStatus:
    try:
        port = int(str(entry.get("port", SSH_PORT_DEFAULT)))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        return SiteStatus(site, "ssh", "error", error=f"puerto no válido: {entry.get('port')!r}")
    user = str(entry.get("user") or opts["sshUser"])
    st = SiteStatus(site, "ssh", "error", port=port, mode="ssh")
    if not _SSH_USER_RE.match(user):
        st.error = f"usuario SSH no válido: {user!r}"
        return st
    try:
        banner, algs = read_ssh_kexinit(site, port, timeout)
    except (OSError, ConnectionError, UnicodeError) as exc:
        st.error = f"puerto {port} (ssh): {_brief(exc)}"
        return st
    st.methods, error = ssh_auth_methods(site, port, user, timeout)
    st.status, st.auth = judge_ssh_auth(st.methods, error)
    if opts["enabled"]:
        try:
            st.analysis = assess_ssh(banner, algs)
        except Exception as exc:  # el análisis nunca debe ocultar el estado de autenticación
            print(f"[AVISO] {st.label}: no se pudieron analizar los algoritmos: {_brief(exc)}", file=sys.stderr)
    return st


def load_config(path: str, output: Optional[str] = None) -> dict:
    path = os.path.expanduser(path)
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise ValueError("el config debe ser un objeto JSON")
    if output is not None:  # -o/--output prevalece sobre el config
        cfg["output"] = output
    if not cfg.get("output"):
        raise ValueError("falta el campo 'output' en el config")
    if not isinstance(cfg.get("sites"), list):
        raise ValueError("falta la lista 'sites' en el config")
    return cfg


def check_options(cfg: dict) -> dict:
    """Opciones del bloque «checks» del config, con sus valores por defecto."""
    raw = cfg.get("checks") or {}
    if not isinstance(raw, dict):
        raise ValueError("el campo 'checks' debe ser un objeto JSON")
    date = raw.get("chromeDate")
    ca_file = raw.get("caFile")
    if ca_file:
        ca_file = os.path.expanduser(ca_file)
        if not os.path.isfile(ca_file):
            raise ValueError(f"checks.caFile no existe: {ca_file}")
    return {
        "enabled": bool(raw.get("enabled", True)),
        "mail": bool(raw.get("mail", True)),
        "notifyChrome": bool(raw.get("notifyChrome", False)),
        "chromeDate": dt.date.fromisoformat(date) if date else CHROME_P256_DATE,
        "caFile": ca_file,
        "sshUser": str(raw.get("sshUser") or SSH_USER_DEFAULT),
    }


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="check_certs.py",
        description="Comprueba la vigencia de los certificados SSL/TLS de los sitios de un config.json, "
                    "genera un informe HTML y envía notificaciones para los certificados próximos a caducar. "
                    "Informa además de la afectación por Chrome (CA ECDSA P-256) y de las recomendaciones PQC.",
    )
    parser.add_argument("-c", "--config", required=True, help="fichero de configuración JSON (obligatorio)")
    parser.add_argument("-o", "--output", help="fichero HTML de salida; sustituye al campo 'output' del config")
    parser.add_argument("-t", "--timeout", type=int, help="timeout de conexión en segundos "
                        f"(por defecto {TIMEOUT_DEFAULT}, o el valor 'timeout' del config)")
    parser.add_argument("--no-checks", action="store_true",
                        help="solo comprueba la caducidad (sin análisis de Chrome ni PQC)")
    parser.add_argument("-q", "--quiet", action="store_true", help="suprime el detalle por sitio en la salida")
    return parser.parse_args(argv)


def _alert_message(st: SiteStatus) -> str:
    if st.type == "ssh":
        return f"ALERTA: el servidor SSH {st.label} {st.auth}"
    if st.days is not None and st.days < 0:
        return (f"ALERTA: el certificado SSL/TLS de {st.site} ({st.type}) "
                f"está caducado desde hace {-st.days} día(s)")
    if st.days == 0:
        return f"ALERTA: el certificado SSL/TLS de {st.site} ({st.type}) caduca hoy"
    return f"ALERTA: el certificado SSL/TLS de {st.site} ({st.type}) caduca en {st.days} día(s)"


def _send_notification(notify_cfg: dict, message: str) -> bool:
    cmd = [notify_cfg["command"]]
    if notify_cfg.get("paramColor"):
        cmd += [notify_cfg["paramColor"], notify_cfg.get("colorKO", "")]
    if notify_cfg.get("paramMessage"):
        cmd += [notify_cfg["paramMessage"], message]
    cmdline = " ".join(shlex.quote(part) for part in cmd)
    try:
        completed = subprocess.run(cmdline, shell=True)
        if completed.returncode != 0:
            print(f"[AVISO] el comando de notificación terminó con código {completed.returncode}: {cmdline}",
                  file=sys.stderr)
        return completed.returncode == 0
    except OSError as exc:
        print(f"[AVISO] no se pudo ejecutar la notificación: {exc}", file=sys.stderr)
        return False


def _console_line(st: SiteStatus) -> str:
    tag = STATUS_LABELS[st.status].ljust(7)
    if st.status == "error":
        return f"[{tag}] {st.label} ({st.type}): {st.error}"
    if st.type == "ssh":
        line = f"[{tag}] {st.label} (ssh): {st.auth}"
        a = st.analysis
        if a:
            line += (f" | PQC: {a.count('fail')} incumplimiento(s), "
                     f"{a.count('warn')} aviso(s), {a.count('unknown')} sin comprobar")
        return line
    detail = f"puerto {st.port}/{st.mode}"
    if st.days < 0:
        days_txt = f"caducado hace {-st.days} día(s)"
    elif st.days == 0:
        days_txt = "caduca hoy"
    else:
        days_txt = f"caduca en {st.days} día(s)"
    line = f"[{tag}] {st.site} ({st.type}, {detail}): {days_txt}"
    a = st.analysis
    if a:
        if a.chrome_applies:
            chrome = {"affected": "AFECTADO", "safe": "sin problema", "unknown": "no comprobado"}[a.chrome]
            line += f" | Chrome: {chrome}"
        line += (f" | PQC: {a.count('fail')} incumplimiento(s), "
                 f"{a.count('warn')} aviso(s), {a.count('unknown')} sin comprobar")
    return line


# Orden de grupos en el informe: primero el rojo (más urgente), luego naranja, verde y errores.
_STATUS_ORDER = {"ko": 0, "warn": 1, "ok": 2, "error": 3}


def _sort_key(st: SiteStatus):
    # Dentro de cada grupo, primero los que caducan antes; desempate alfabético por site.
    expiry_ts = st.expiry.timestamp() if st.expiry is not None else float("inf")
    if st.type == "ssh" and st.status == "ko":
        expiry_ts = float("-inf")  # un SSH con contraseña encabeza el informe
    return (_STATUS_ORDER[st.status], expiry_ts, st.site)


def _chips_html(counts: Counter) -> str:
    items = [
        ("Total", counts["ok"] + counts["warn"] + counts["ko"] + counts["error"], "dot-total"),
        ("OK", counts["ok"], "dot-ok"),
        ("Aviso", counts["warn"], "dot-warn"),
        ("Crítico", counts["ko"], "dot-ko"),
        ("Error", counts["error"], "dot-error"),
    ]
    return "\n".join(
        f'<span class="chip"><span class="dot {cls}"></span>{label}: <b>{n}</b></span>'
        for label, n, cls in items
    )


def _analysis_chips(statuses) -> str:
    done = [st.analysis for st in statuses if st.analysis]
    has_ssh = any(st.type == "ssh" for st in statuses)
    if not done and not has_ssh:
        return ""
    items = [
        ("Con fallos PQC", sum(a.count("fail") > 0 for a in done), "dot-warn"),
    ]
    if any(a.chrome_applies for a in done):
        items.insert(0, ("Afectados por Chrome", sum(a.chrome == "affected" for a in done), "dot-ko"))
    if has_ssh:
        items.append(("SSH con contraseña o sin autenticación",
                      sum(st.type == "ssh" and st.status == "ko" for st in statuses), "dot-ko"))
    return "".join(
        f'\n<span class="chip"><span class="dot {cls}"></span>{label}: <b>{n}</b></span>'
        for label, n, cls in items
    )


def _pill_html(status: str) -> str:
    return f'<span class="pill pill-{status}">{STATUS_LABELS[status]}</span>'


def _days_html(st: SiteStatus) -> str:
    if st.days is None:
        return '<span class="muted">—</span>'
    if st.days < 0:
        return f'<span class="days {st.status}">{st.days}</span> <span class="muted">· caducado</span>'
    if st.days == 0:
        return f'<span class="days {st.status}">0</span> <span class="muted">· caduca hoy</span>'
    return f'<span class="days {st.status}">{st.days}</span> <span class="muted">· días</span>'


def _badge(cls: str, text: str) -> str:
    return f'<span class="pill pill-{cls}">{text}</span>'


def _chrome_html(st: SiteStatus) -> str:
    a = st.analysis
    if not a or not a.chrome_applies:
        return '<span class="muted">—</span>'
    return {"affected": _badge("ko", "AFECTADO"), "safe": _badge("ok", "OK"),
            "unknown": _badge("error", "SIN COMPROBAR")}[a.chrome]


def _pqc_html(st: SiteStatus) -> str:
    a = st.analysis
    if not a:
        return '<span class="muted">—</span>'
    if a.count("fail"):
        cls, text = "ko", f"{a.count('fail')} FALLO(S)"
    elif a.count("unknown"):
        cls, text = "error", "INCOMPLETO"
    elif a.count("warn"):
        cls, text = "warn", f"{a.count('warn')} AVISO(S)"
    else:
        cls, text = "ok", "CUMPLE"
    # botón: despliega o pliega el mismo «Ver análisis» de la fila
    return ('<span class="pqc">'
            f'<button type="button" class="pill pill-{cls} pill-btn" aria-expanded="false" '
            f'title="Ver u ocultar el análisis">{text}</button>'
            '<button type="button" class="close-btn" aria-label="Cerrar el análisis" '
            'title="Cerrar el análisis" hidden>×</button></span>')


def _details_html(a: "Analysis") -> str:
    marks = {"fail": "✗", "warn": "!", "unknown": "?", "pass": "✓"}
    chrome_level = {"affected": "fail", "safe": "pass", "unknown": "unknown", "na": None}[a.chrome]
    findings = [Finding(chrome_level, "Chrome: cadena", a.chrome_text)] if chrome_level else []
    findings += sorted(a.findings, key=lambda f: list(marks).index(f.level))
    items = "".join(
        f'<li class="f-{f.level}"><b>{marks[f.level]} {html.escape(f.area)}:</b> {html.escape(f.text)}</li>'
        for f in findings
    )
    return f"<details><summary>Ver análisis</summary><ul>{items}</ul></details>"


def _notes_html(statuses, chrome_date: dt.date) -> str:
    if not any(st.analysis for st in statuses):
        return ""
    chrome_note = (
        f'<p><b>Chrome</b>: a partir del {chrome_date:%d/%m/%Y} prevé dejar de confiar en las CA con clave '
        'ECDSA P-256 (<a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/">anuncio</a>). '
        'La cadena se construye con las raíces de este equipo y Chrome podría elegir otra.</p>'
    )
    if not any(st.analysis and st.analysis.chrome_applies for st in statuses):
        chrome_note = ""
    return (
        '  <section class="notes">'
        f'{chrome_note}'
        '<p><b>PQC (NSA PP-26-4956)</b>: criterios pensados para sistemas de seguridad nacional de EE. UU.; '
        'solo se evalúa lo observable desde fuera. Quedan por revisar a mano: inventario del resto de criptografía '
        '(IPsec, Wi-Fi, firma de código, identidades), actualización de software y firmware, re-firmado, '
        'responsables de cada certificado, plan de mitigación, aislamiento y detección en tráfico. '
        'Tampoco se mide el tamaño de los parámetros DHE de TLS 1.2.</p></section>'
    )


def _row_html(st: SiteStatus, show_chrome: bool = True) -> str:
    site_cell = f'<span class="host">{html.escape(st.site)}</span>'
    if st.error:
        error = html.escape(st.error)
        site_cell += f'<span class="errmsg" title="{error}">{error}</span>'
    elif st.port:
        mode_txt = {"tls": "TLS", "ssh": "SSH"}.get(st.mode, "STARTTLS")
        site_cell += f'<span class="port">puerto {st.port} · {mode_txt}</span>'
    if st.auth:
        site_cell += f'<span class="auth {st.status}">Autenticación: {html.escape(st.auth)}</span>'
    if st.analysis:
        site_cell += _details_html(st.analysis)
    site_cell = f"<div>{site_cell}</div>"
    expiry = local_expiry_str(st.expiry) if st.expiry else "—"
    if st.type == "ssh":
        expiry = '<span class="muted">no caduca</span>'
    cells = [
        ("Sitio", site_cell),
        ("Tipo", f'<span class="type">{html.escape(st.type)}</span>'),
        ("Caduca", expiry),
        ("Días restantes", _days_html(st)),
        ("Estado", _pill_html(st.status)),
        ("Chrome", _chrome_html(st)),
        ("PQC (NSA)", _pqc_html(st)),
    ]
    # sin sentido para este protocolo: en la vista de fichas se ocultan
    unused = set() if st.type == "web" else {"Chrome"}
    if st.type == "ssh":
        unused.update(("Caduca", "Días restantes"))
    if not show_chrome:
        cells = [cell for cell in cells if cell[0] != "Chrome"]
    tds = ""
    for label, value in cells:
        css = ' class="unused"' if label in unused else ""
        tds += f'<td data-label="{label}"{css}>{value}</td>'
    return f'<tr class="{st.status}">{tds}</tr>'


def render_html(statuses, warn_days: int, config_name: str,
                chrome_date: dt.date = CHROME_P256_DATE) -> str:
    generated = dt.datetime.now().astimezone()
    offset_minutes = int(generated.utcoffset().total_seconds() // 60)
    sign = "+" if offset_minutes >= 0 else "-"
    hours, minutes = divmod(abs(offset_minutes), 60)
    generated_txt = f"{generated:%d/%m/%Y %H:%M} (UTC{sign}{hours:02d}:{minutes:02d})"
    counts = Counter(st.status for st in statuses)
    ordered = sorted(statuses, key=_sort_key)
    show_chrome = any(st.type == "web" for st in ordered)  # sin sitios web no hay columna
    rows = "\n".join(_row_html(st, show_chrome) for st in ordered)
    if not rows:
        rows = '<tr class="error"><td data-label="Sitio" colspan="6">No hay sitios configurados</td></tr>'
    return _HTML.substitute(
        CSS=_CSS,
        GENERATED=generated_txt,
        WARN=warn_days,
        WARN3=warn_days * 3,
        CHIPS=_chips_html(counts) + _analysis_chips(ordered),
        NOTES=_notes_html(ordered, chrome_date),
        ROWS=rows,
        CHROME_TH="<th>Chrome</th>" if show_chrome else "",
        FOOT=f"check_certs.py · config: {html.escape(config_name)} · {generated_txt}",
    )


def main(argv=None) -> int:
    args = _parse_args(argv)
    try:
        cfg = load_config(args.config, args.output)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[FATAL] {args.config}: {exc}", file=sys.stderr)
        return 1

    notify_cfg = cfg.get("notify") or {}
    if not notify_cfg.get("days") and notify_cfg.get("days") != 0:
        print("[AVISO] notify.days no definido; se usa el valor por defecto 7", file=sys.stderr)
    try:
        warn_days = int(notify_cfg.get("days", 7))
        raw_timeout = args.timeout if args.timeout is not None else cfg.get("timeout", TIMEOUT_DEFAULT)
        timeout = int(raw_timeout)
    except (TypeError, ValueError):
        print("[FATAL] los campos notify.days / timeout deben ser numéricos", file=sys.stderr)
        return 1
    try:
        opts = check_options(cfg)
    except (TypeError, ValueError) as exc:
        print(f"[FATAL] {args.config}: {exc}", file=sys.stderr)
        return 1
    if args.no_checks:
        opts["enabled"] = False
    if opts["enabled"] and sys.version_info < (3, 10):
        print("[AVISO] con Python anterior a 3.10 no se puede leer la cadena de certificados; "
              "la columna Chrome quedará como «sin comprobar»", file=sys.stderr)

    results = []
    for entry in cfg.get("sites", []):
        if not isinstance(entry, dict):
            continue
        site = str(entry.get("site", "")).strip()
        stype = str(entry.get("type", "web")).strip().lower()
        if not site:
            continue
        try:
            if stype == "ssh":
                st = evaluate_ssh(site, entry, timeout, opts)
            else:
                st = evaluate_site(site, stype, timeout, warn_days, opts)
        except Exception as exc:  # red de seguridad: nunca abortar el informe entero
            st = SiteStatus(site, stype, "error", error=_brief(exc))
        results.append(st)
        if not args.quiet:
            print(_console_line(st))

    notified_ok = True
    if notify_cfg.get("command"):
        seen = set()
        messages = [_alert_message(st) for st in results if st.status == "ko"]  # caducidad o SSH con contraseña
        if opts["notifyChrome"]:
            messages += [
                f"ALERTA: Chrome prevé dejar de confiar en el certificado de {st.site} ({st.type}) "
                f"el {opts['chromeDate']:%d/%m/%Y} (CA ECDSA P-256)"
                for st in results
                if st.analysis and st.analysis.chrome_applies and st.analysis.chrome == "affected"
            ]
        for message in messages:
            if message in seen:
                continue
            seen.add(message)
            if not args.quiet:
                print(f"[NOTIF ] {message}")
            if not _send_notification(notify_cfg, message):
                notified_ok = False
    else:
        print("[AVISO] notify.command no definido; no se envían notificaciones", file=sys.stderr)

    out_path = os.path.expanduser(cfg["output"])
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(render_html(results, warn_days, os.path.basename(args.config), opts["chromeDate"]))

    counts = Counter(st.status for st in results)
    print(f"Informe: {out_path}")
    print(f"Comprobados {len(results)} sitio(s): {counts['ok']} ok, {counts['warn']} aviso, "
          f"{counts['ko']} crítico(s), {counts['error']} error(es).")
    done = [st.analysis for st in results if st.analysis]
    if done:
        chrome = ""
        if any(a.chrome_applies for a in done):
            chrome = (f"{sum(a.chrome == 'affected' for a in done)} afectado(s) por Chrome, "
                      f"{sum(a.chrome == 'unknown' for a in done)} sin comprobar, ")
        print(f"Análisis: {chrome}{sum(a.count('fail') > 0 for a in done)} con incumplimientos PQC.")
    return 0 if notified_ok else 1


if __name__ == "__main__":
    sys.exit(main())
