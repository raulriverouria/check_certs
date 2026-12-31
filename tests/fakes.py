"""Servidores de prueba en 127.0.0.1 y una PKI desechable (se genera en cada ejecución)."""
import os
import socket
import ssl
import subprocess
import threading
import time

PKI = None  # directorio de la PKI; lo fija make_pki()


def _openssl(*args):
    subprocess.run(("openssl",) + args, cwd=PKI, check=True, capture_output=True)


def pki(name):
    return os.path.join(PKI, name)


def _join(name, *parts):
    with open(pki(name), "w") as out:
        for part in parts:
            with open(pki(part)) as fh:
                out.write(fh.read())


def make_pki(folder):
    """CA privada ECDSA P-256, hoja para localhost, intermedia a punto de caducar y un autofirmado débil."""
    global PKI
    PKI = folder
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", "ca.key", "-out", "ca.pem", "-days", "400", "-subj", "/CN=Casa CA P256",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    with open(pki("leaf.ext"), "w") as fh:
        fh.write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                 "extendedKeyUsage=serverAuth\n")
    with open(pki("ca.ext"), "w") as fh:
        fh.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr",
             "-subj", "/CN=localhost")
    _openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
             "-out", "leaf.pem", "-days", "90", "-extfile", "leaf.ext")
    _openssl("req", "-newkey", "rsa:3072", "-nodes", "-keyout", "int.key", "-out", "int.csr",
             "-subj", "/CN=Intermedia corta")
    _openssl("x509", "-req", "-in", "int.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
             "-out", "int.pem", "-days", "5", "-extfile", "ca.ext")
    _openssl("x509", "-req", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key", "-CAcreateserial",
             "-out", "leaf_int.pem", "-days", "90", "-extfile", "leaf.ext")
    _join("chain_int.pem", "leaf_int.pem", "int.pem")
    _join("chain_ca.pem", "leaf.pem", "ca.pem")
    _openssl("req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", "weak.key", "-out", "weak.pem",
             "-days", "30", "-subj", "/CN=otro.example", "-addext", "subjectAltName=DNS:otro.example")
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", "ec.key", "-out", "ec.pem", "-days", "1000", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost")
    for name, option in (("dh1024", "dh_rfc5114:1"), ("dh2048ike", "dh_rfc5114:2")):
        _openssl("genpkey", "-genparam", "-algorithm", "DHX", "-pkeyopt", option, "-out", f"{name}.pem")
    _openssl("genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048", "-out", "ffdhe2048.pem")


def serve(handler):
    """Arranca un servidor TCP en un puerto libre; handler(conn) por cada conexión."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(64)

    def run(conn):
        try:
            conn.settimeout(20)
            handler(conn)
        except Exception:
            pass
        finally:
            conn.close()

    def loop():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=run, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return server.getsockname()[1]


def _context(cert, key, versions=None, ciphers=None, client_cert=False, dh=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ciphers:
        ctx.set_ciphers(ciphers)
    ctx.load_cert_chain(pki(cert), pki(key))
    if dh:
        ctx.load_dh_params(pki(dh))
    if versions:
        ctx.minimum_version, ctx.maximum_version = versions
    if client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(pki("ca.pem"))
    return ctx


def tls_server(cert="leaf.pem", key="leaf.key", **options):
    ctx = _context(cert, key, **options)

    def handler(conn):
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)
    return serve(handler)


def smtp_server():
    """SMTP que solo ofrece TLS mediante STARTTLS."""
    ctx = _context("leaf.pem", "leaf.key")

    def handler(conn):
        conn.sendall(b"220 prueba\r\n")
        if not conn.recv(1024).startswith(b"EHLO"):
            return
        conn.sendall(b"250 STARTTLS\r\n")
        if not conn.recv(1024).startswith(b"STARTTLS"):
            return
        conn.sendall(b"220 adelante\r\n")
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)
    return serve(handler)


def _recv(conn, size):
    out = b""
    while len(out) < size:
        chunk = conn.recv(size - len(out))
        if not chunk:
            raise ConnectionError
        out += chunk
    return out


def read_client_hello(conn):
    """Devuelve (versión, cifrados ofrecidos)."""
    head = _recv(conn, 5)
    body = _recv(conn, int.from_bytes(head[3:5], "big"))[4:]
    pos = 35 + body[34]
    size = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    return body[0:2], [int.from_bytes(body[i:i + 2], "big") for i in range(pos, pos + size, 2)]


def _alert(level, code):
    return b"\x15\x03\x03\x00\x02" + bytes((level, code))


def only_suites(accepted, warning_first=False):
    """Servidor TLS <= 1.2 simulado que solo admite esos cifrados (llega hasta el ServerHello)."""
    def handler(conn):
        version, offered = read_client_hello(conn)
        match = [s for s in accepted if s in offered]
        if not match:
            conn.sendall(_alert(2, 40))
            return
        if warning_first:
            conn.sendall(_alert(1, 112))  # unrecognized_name: aviso, no corta
        body = version + os.urandom(32) + b"\x00" + match[0].to_bytes(2, "big") + b"\x00"
        message = b"\x02" + len(body).to_bytes(3, "big") + body
        conn.sendall(b"\x16" + version + len(message).to_bytes(2, "big") + message)
        time.sleep(1)
    return serve(handler)


def ssh_server(kex, hostkeys):
    """Solo saludo y KEXINIT: basta para leer los algoritmos; la autenticación queda sin saber."""
    lists = (kex, hostkeys, ["aes256-gcm@openssh.com"], ["aes256-gcm@openssh.com"],
             ["hmac-sha2-256"], ["hmac-sha2-256"], ["none"], ["none"], [], [])
    payload = b"\x14" + bytes(16)
    for names in lists:
        raw = ",".join(names).encode()
        payload += len(raw).to_bytes(4, "big") + raw
    payload += bytes(5)
    padding = 16 - (len(payload) + 5) % 8
    packet = (len(payload) + padding + 1).to_bytes(4, "big") + bytes((padding,)) + payload + bytes(padding)

    def handler(conn):
        conn.sendall(b"SSH-2.0-prueba\r\n" + packet)
        conn.recv(1024)
    return serve(handler)


def alert_and_hold():
    """Responde con una alerta fatal y deja la conexión abierta."""
    def handler(conn):
        read_client_hello(conn)
        conn.sendall(_alert(2, 70))
        time.sleep(10)
    return serve(handler)


def closer():
    """Cierra la conexión sin decir nada."""
    return serve(lambda conn: None)
