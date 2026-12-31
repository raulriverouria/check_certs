#!/usr/bin/env python3
"""Servidor web para lanzar comprobaciones interactivas con check_certs.py.

Todo cuelga de ``/certs/``; ``/`` redirige ahí y el resto es 404. Sirve ``web/index.html`` y expone:

    GET  /certs/api/info   tipos soportados y opciones activas
    POST /certs/api/scan   {"site": "...", "type": "web|smtp|imap|ssh", "port": 8443, "user": "..."}
                           («port» es opcional; «user» solo se usa en ssh)

Reutiliza las funciones de check_certs.py, así que el resultado es el mismo que
el del informe HTML. Solo biblioteca estándar. Los ajustes están al principio
de este fichero; por entorno: PORT (8080) y MAX_SCANS (4).
"""
import dataclasses
import ipaddress
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import check_certs as cc

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
TYPES = ["web", "smtp", "imap", "ssh"]

# ---------------------------------------------------------------------------
# Ajustes (editar aquí)
# ---------------------------------------------------------------------------
PREFIX = "/certs"  # ruta base de todas las URLs
WARN_DAYS = 7      # días restantes a partir de los cuales el estado pasa a AVISO/CRÍTICO
TIMEOUT = 10       # segundos de timeout de conexión
CHECKS = {         # mismo significado que el bloque «checks» de check_certs.py
    "enabled": True,          # análisis Chrome + PQC (False: solo caducidad)
    "mail": True,             # analizar también smtp e imap
    "chromeDate": "2027-03-15",
    "sshUser": "certcheck",   # usuario con el que se sondea SSH
    # "caFile": "/ruta/mi-ca.pem",  # raíz de tu CA privada
}
MAX_SCANS = int(os.environ.get("MAX_SCANS", "4"))   # escaneos simultáneos
_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?"
                      r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?)*$")
_SLOTS = threading.BoundedSemaphore(MAX_SCANS)
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_RUNNING = {}  # id enviado por la página -> cc.Cancellation, para el botón «Parar»


SETTINGS = {
    "warn_days": WARN_DAYS,
    "timeout": TIMEOUT,
    "opts": cc.check_options({"checks": CHECKS}),
}


def valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOST_RE.match(host))


def _extra_classical(st: "cc.SiteStatus", by_area: dict):
    """Intercambios clásicos que «Grupos clásicos» no mira: P-384, P-521, ffdhe3072 y TLS 1.2
    (que no tiene PQC). True: admite alguno; None: no se pudo comprobar; False: ninguno."""
    p384 = by_area.get("P-384")
    if p384 and p384.level == "pass":
        return True
    target = (st.site, st.port, st.mode, st.type)
    results = []
    for group in ("secp521r1", "ffdhe3072"):
        accepted, chosen, _ = cc._probe13(target, SETTINGS["timeout"], (group,))
        results.append((True if chosen == group else None) if accepted else accepted)
    results.append(cc._probe12(target, SETTINGS["timeout"], tuple(cc.TLS12_SUITES))[0])
    if any(r is True for r in results):
        return True
    return None if any(r is None for r in results) else False


def pqc_summary(st: "cc.SiteStatus") -> dict:
    """¿Ofrece el servidor intercambio de claves post-cuántico? Se deduce de los hallazgos
    de check_certs.py («Intercambio PQC», «Chrome: híbrido» o «Híbrido X25519MLKEM768», «Grupos clásicos»...).
    level: ok = solo PQC, warn = PQC y clásicos (elige el cliente), ko = no / no lo prioriza,
    unknown = sin comprobar."""
    a, stype = st.analysis, st.type
    by_area = {f.area: f for f in a.findings}
    kex = by_area.get("Intercambio PQC")
    if kex is None or kex.level not in ("pass", "warn", "fail"):
        return {"state": "unknown", "level": "unknown", "title": "Sin comprobar", "groups": [],
                "text": "No se pudo comprobar si ofrece intercambio de claves post-cuántico."}
    if kex.level == "fail":
        return {"state": "no", "level": "ko", "title": "No", "groups": [],
                "text": "No ofrece ningún intercambio de claves post-cuántico: ningún cliente puede elegirlo."}
    m = re.search(r"^ofrece (.*?), pero no", kex.text) or re.search(r"\(([^)]*)\)", kex.text)
    groups = [g.strip() for g in m.group(1).split(",")] if m else []
    hybrid = next((by_area[x] for x in cc._HYBRID_AREAS if x in by_area), None)
    if hybrid and hybrid.level == "pass" and "X25519MLKEM768" not in groups:
        groups.append("X25519MLKEM768")
    if stype == "ssh":
        classical = "Intercambio clásico" in by_area
    else:
        classic = by_area.get("Grupos clásicos")
        if classic is None or classic.level == "unknown":
            classical = None
        elif classic.level in ("warn", "fail"):  # fail: admite secp256r1 ya prohibida
            classical = True
        else:
            classical = _extra_classical(st, by_area)
    pref = by_area.get("Preferencia PQC")
    ignores = bool(pref and pref.level == "fail")
    text = "Ofrece intercambio de claves post-cuántico" + (f" ({', '.join(groups)}). " if groups else ". ")
    if ignores:
        level, title = "ko", "Sí, pero no lo prioriza"
        text += ("Ante un cliente que prefiere post-cuántico, el servidor elige uno clásico: "
                 "el cliente no puede conseguirlo aunque quiera.")
    elif classical:
        level, title = "warn", "Sí, junto a clásicos"
        text += "También admite algoritmos clásicos, así que es el cliente quien decide si usa el post-cuántico."
    elif classical is None:
        level, title = "unknown", "Sí, sin comprobar si admite clásicos"
        text += "No se pudo comprobar si además admite algoritmos clásicos."
    else:
        level, title = "ok", "Solo post-cuántico"
        text += "Rechaza los algoritmos clásicos comprobados: todos los clientes tienen que usar el post-cuántico."
    return {"state": "yes", "level": level, "title": title, "groups": groups, "classical": classical,
            "ignoresPreference": ignores, "text": text}


def status_to_dict(st: "cc.SiteStatus") -> dict:
    out = {
        "site": st.site, "type": st.type, "label": st.label, "status": st.status,
        "statusLabel": cc.STATUS_LABELS[st.status], "days": st.days, "port": st.port,
        "mode": st.mode, "error": st.error, "auth": st.auth, "methods": st.methods,
        "expiry": st.expiry.isoformat() if st.expiry else None,
        "expiryLocal": cc.local_expiry_str(st.expiry) if st.expiry else None,
        "analysis": None,
    }
    a = st.analysis
    if a:
        out["analysis"] = {
            "chrome": a.chrome, "chromeText": a.chrome_text, "chromeApplies": a.chrome_applies,
            "findings": [dataclasses.asdict(f) for f in a.findings],
            "certNotes": a.cert_notes,
            "pqc": pqc_summary(st),
            "counts": {lvl: a.count(lvl) for lvl in ("fail", "warn", "unknown", "pass")},
        }
    return out


def scan(site: str, stype: str, port, user) -> dict:
    s = SETTINGS
    entry = {"site": site, "type": stype, "port": port}
    if user:
        entry["user"] = user
    try:
        if stype == "ssh":
            st = cc.evaluate_ssh(site, entry, s["timeout"], s["opts"])
        else:
            st = cc.evaluate_site(site, stype, s["timeout"], s["warn_days"], s["opts"], port)
    except Exception as exc:  # igual que main(): nunca abortar
        st = cc.SiteStatus(site, stype, "error", error=cc._brief(exc))
    return status_to_dict(st)


class Handler(BaseHTTPRequestHandler):
    server_version = "CertScan"
    timeout = 30  # segundos para recibir una petición; no limita la duración del análisis

    def _json(self, code: int, payload: dict) -> None:
        try:
            self._send_json(code, payload)
        except (BrokenPipeError, ConnectionResetError):
            pass  # el navegador dejó de esperar (análisis detenido)

    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, sep, query = self.path.partition("?")
        # Sin la barra final fallarían las rutas relativas de la página. «/» usa 302 para que
        # el navegador no lo cachee si más adelante la raíz del host sirve otra cosa.
        if path in ("/", PREFIX):
            self.send_response(302 if path == "/" else 301)
            self.send_header("Location", f"{PREFIX}/{sep}{query}")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if path == f"{PREFIX}/api/info":
            o = SETTINGS["opts"]
            return self._json(200, {
                "types": TYPES, "warnDays": SETTINGS["warn_days"], "timeout": SETTINGS["timeout"],
                "checks": o["enabled"], "chromeDate": o["chromeDate"].isoformat(),
                "sshUser": o["sshUser"],
            })
        if path in (f"{PREFIX}/", f"{PREFIX}/index.html"):
            body = (WEB / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        self._json(404, {"error": "no encontrado"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if path not in (f"{PREFIX}/api/scan", f"{PREFIX}/api/cancel"):
            return self._json(404, {"error": "no encontrado"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(max(0, min(length, 4096))) or b"{}")
            scan_id = str(data.get("id") or "")
            site = cc.normalize_host(str(data.get("site", "")).lower())
            stype = str(data.get("type", "web")).strip().lower()
        except (ValueError, AttributeError):
            return self._json(400, {"error": "petición no válida"})
        if scan_id and not _ID_RE.match(scan_id):
            return self._json(400, {"error": "identificador no válido"})
        if path == f"{PREFIX}/api/cancel":
            running = _RUNNING.get(scan_id)
            if running:
                running.cancel()
            return self._json(200, {"cancelled": bool(running)})
        if stype not in TYPES:
            return self._json(400, {"error": f"tipo desconocido: {stype}"})
        if not valid_host(site):
            return self._json(400, {"error": "nombre de servidor no válido"})
        cancel = cc.Cancellation()
        if scan_id:
            _RUNNING[scan_id] = cancel
        try:
            if not _SLOTS.acquire(timeout=5):
                return self._json(503, {"error": "demasiados escaneos en curso; inténtalo de nuevo"})
            try:
                cc.current.cancel = cancel
                result = scan(site, stype, data.get("port"), str(data.get("user") or "").strip())
            finally:
                cc.current.cancel = None
                cancel.close()
                _SLOTS.release()
        finally:
            _RUNNING.pop(scan_id, None)
        # lo obtenido tras detenerlo está incompleto: no se devuelve
        self._json(200, {"cancelled": True} if cancel.event.is_set() else result)

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} {fmt % args}", flush=True)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    httpd.daemon_threads = True
    print(f"Escuchando en http://0.0.0.0:{port}{PREFIX}/ (Python {sys.version.split()[0]})", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
