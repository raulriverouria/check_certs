"""Pruebas de check_certs.py y server.py. Solo usan servidores locales.

    python3 -m unittest discover -s tests

Las que necesitan certificados se omiten si no está el comando «openssl».
"""
import contextlib
import datetime as dt
import io
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import warnings
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, HERE]
import check_certs as cc  # noqa: E402
import fakes  # noqa: E402
import server  # noqa: E402

T = 3
V = ssl.TLSVersion
_tmp = None


def setUpModule():
    global _tmp
    # unittest restablece los filtros; TLS 1.0 se usa aquí a propósito
    warnings.filterwarnings("ignore", r"ssl\.TLSVersion\.TLSv1.* is deprecated", DeprecationWarning)
    _tmp = tempfile.TemporaryDirectory()
    if shutil.which("openssl"):
        fakes.make_pki(_tmp.name)


def tearDownModule():
    _tmp.cleanup()


needs_pki = unittest.skipUnless(shutil.which("openssl"), "falta el comando openssl")


def target(port, stype="web"):
    return ("localhost", port, "tls", stype)


def analysis(port):
    result = cc.Analysis()
    result.findings = cc.assess_tls(target(port), T)
    return result


def findings(result, *areas):
    return [(f.level, f.area) for f in result.findings if f.area in areas]


def analyze(port, checks=None, mode="tls", stype="web"):
    return cc.analyze("localhost", stype, port, mode, T, cc.check_options({"checks": checks or {}}))


class Hello(unittest.TestCase):
    def test_no_sni_for_ip(self):
        for host in ("2001:db8::1", "::1", "10.1.2.3", "fe80::1%en0"):
            self.assertEqual(cc._sni_extension(host), b"", host)
        self.assertIn(b"example.com", cc._sni_extension("example.com"))

    def test_brackets(self):
        self.assertEqual(cc.normalize_host(" [::1] "), "::1")
        self.assertEqual(cc.normalize_host("[x]"), "[x]")

    def test_warning_alert_does_not_reject(self):
        port = fakes.only_suites([0x000A], warning_first=True)
        self.assertIs(cc._probe_legacy(target(port), T, 1), True)

    def test_fatal_alert_without_close(self):
        start = time.monotonic()
        self.assertIs(cc._probe_legacy(target(fakes.alert_and_hold()), T, 1), False)
        self.assertLess(time.monotonic() - start, 1)

    def test_broken_ciphers_only(self):
        result = analysis(fakes.only_suites([0x0005, 0x000A]))
        self.assertEqual(findings(result, "Cifrados rotos", "Cifrados"),
                         [("fail", "Cifrados rotos"), ("fail", "Cifrados")])

    def test_broken_and_good_ciphers(self):
        result = analysis(fakes.only_suites([0x000A, 0xC030]))
        self.assertEqual(findings(result, "Cifrados rotos", "Cifrados"), [("fail", "Cifrados rotos")])

    def test_silent_server_is_not_a_pass(self):
        result = analysis(fakes.closer())
        self.assertEqual([f[0] for f in findings(result, "Cifrados rotos", "Cifrados")], ["unknown"] * 2)


@needs_pki
class TLS(unittest.TestCase):
    def test_tls12_with_client_certificate(self):
        port = fakes.tls_server(ciphers="ECDHE-RSA-AES256-GCM-SHA384", versions=(V.TLSv1_2,) * 2,
                                client_cert=True)
        self.assertEqual(cc._probe12(target(port), T, tuple(cc._AES256_GCM_SUITES))[:2], (True, "1.2"))
        self.assertIs(cc._probe12(target(port), T, tuple(cc._OTHER_SUITES))[0], False)
        result = analysis(port)
        self.assertEqual(findings(result, "Cifrados rotos", "Cifrados"),
                         [("pass", "Cifrados rotos"), ("pass", "Cifrados")])

    def test_tls13_only(self):
        result = analysis(fakes.tls_server(versions=(V.TLSv1_3,) * 2))
        self.assertEqual(findings(result, "TLS 1.3", "Cifrados rotos"),
                         [("pass", "TLS 1.3"), ("pass", "Cifrados rotos")])

    def test_tls10_only_is_read_and_analyzed(self):
        try:
            port = fakes.tls_server(ciphers="DEFAULT:@SECLEVEL=0", versions=(V.TLSv1,) * 2)
            expiry = cc._fetch_not_after("localhost", port, "tls", "web", T)
        except (ssl.SSLError, ValueError) as exc:
            self.skipTest(f"este OpenSSL no permite TLS 1.0: {exc}")
        self.assertIsNotNone(expiry)
        result = analyze(port)
        self.assertEqual(findings(result, "TLS antiguo"), [("fail", "TLS antiguo")])
        self.assertNotIn(("unknown", "Certificado"), findings(result, "Certificado"))


@needs_pki
class Certificate(unittest.TestCase):
    def setUp(self):
        self.ca = {"caFile": fakes.pki("ca.pem")}

    def test_good_certificate_with_private_ca(self):
        result = analyze(fakes.tls_server(), self.ca)
        self.assertEqual(result.cert_notes, [])
        self.assertEqual(result.chrome, "safe")
        self.assertIn("privada", result.chrome_text)

    def test_unknown_p256_ca_is_affected(self):
        result = analyze(fakes.tls_server("chain_ca.pem"))
        self.assertEqual(result.chrome, "affected")
        self.assertIn("caFile", result.chrome_text)
        self.assertTrue(any("no se puede validar" in n for n in result.cert_notes), result.cert_notes)

    def test_system_root_in_cafile_is_not_private(self):
        with mock.patch.object(cc, "_CA_BUNDLES", (fakes.pki("ca.pem"),)):
            self.assertEqual(analyze(fakes.tls_server("chain_ca.pem"), self.ca).chrome, "affected")

    def test_other_name_and_self_signed(self):
        result = analyze(fakes.tls_server("weak.pem", "weak.key", ciphers="DEFAULT:@SECLEVEL=0"))
        notes = " ".join(result.cert_notes)
        self.assertIn("no es válido para «localhost»", notes)
        self.assertIn("otro.example", notes)
        self.assertIn("cadena", notes)
        self.assertFalse(any("válido" in f.text for f in result.findings))

    def test_intermediate_expiring_first(self):
        result = analyze(fakes.tls_server("chain_int.pem"), self.ca)
        self.assertTrue(any("Intermedia corta" in n for n in result.cert_notes), result.cert_notes)

    def test_notes_failure_keeps_analysis(self):
        with mock.patch.object(cc, "certificate_notes", side_effect=ValueError("boom")):
            result = analyze(fakes.tls_server(), self.ca)
        self.assertTrue(findings(result, "Certificado") and findings(result, "Firmas"))
        self.assertIn("boom", result.cert_notes[0])

    def test_name_matching(self):
        san = (("DNS", "*.example.com"), ("DNS", "xn--espaa-rta.es"), ("IP Address", "0:0:0:0:0:0:0:1"))
        for host, expected in (("a.example.com", True), ("A.Example.Com.", True), ("example.com", False),
                               ("a.b.example.com", False), ("españa.es", True), ("::1", True), ("::2", False)):
            self.assertIs(cc._name_matches(host, san), expected, host)

    def test_shown_in_report_console_and_web(self):
        port = fakes.tls_server()
        st = cc.SiteStatus("localhost", "web", "ok", days=29, port=port, mode="tls", analysis=analyze(port))
        self.assertIn("Certificado: la cadena no se puede validar", cc.render_html([st], 7, "c.json"))
        self.assertIn("| Certificado: ", cc._console_line(st))
        self.assertTrue(server.status_to_dict(st)["analysis"]["certNotes"])


class LegacyKeyExchange(unittest.TestCase):
    """Intercambio RSA, DSA y parámetros DHE de TLS 1.2."""

    AREAS = ("Intercambio RSA", "DSA", "Grupo DHE")

    def check(self, port):
        result = cc.Analysis()
        result.findings = cc.assess_legacy_key_exchange(target(port), T)
        return result

    def test_static_rsa_with_good_cipher(self):
        result = analysis(fakes.only_suites([0xC030, 0x009D]))
        self.assertEqual(findings(result, "Intercambio RSA", "Cifrados"),
                         [("fail", "Intercambio RSA"), ("pass", "Cifrados")])

    def test_dhe_dss(self):
        result = self.check(fakes.only_suites([0x00A3]))
        self.assertEqual([(f.level, f.urgent) for f in result.findings if f.area == "DSA"], [("fail", True)])

    def test_silent_server_is_not_a_pass(self):
        self.assertEqual(findings(self.check(fakes.closer()), *self.AREAS), [("unknown", a) for a in self.AREAS])

    @needs_pki
    def test_ecdhe_only(self):
        result = self.check(fakes.tls_server(ciphers="ECDHE-RSA-AES256-GCM-SHA384"))
        self.assertEqual(findings(result, *self.AREAS), [("pass", a) for a in self.AREAS])

    @needs_pki
    def test_dh_parameters_of_a_real_server(self):
        for name, level, text in (("dh1024.pem", "fail", "IKE 22"), ("dh2048ike.pem", "fail", "IKE 23"),
                                  ("ffdhe2048.pem", "pass", "2048")):
            port = fakes.tls_server(ciphers="DHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0",
                                    versions=(V.TLSv1_2,) * 2, dh=name)
            found = [f for f in self.check(port).findings if f.area == "Grupo DHE"]
            self.assertEqual([(f.level, f.urgent) for f in found], [(level, level == "fail")], name)
            self.assertIn(text, found[0].text, name)


def cert(key, curve=None, bits=None):
    return cc.CertInfo(key, curve, bits, "SHA-384", "x", False)


class NistDates(unittest.TestCase):
    """P-256 y Ed25519: aviso hasta que NIST las prohíbe y fallo después."""

    def when(self, banned):
        date = dt.date(2000, 1, 1) if banned else dt.date(2999, 1, 1)
        return mock.patch.object(cc, "NIST_P256_DATE", date)

    def test_key_levels(self):
        for banned, level in ((False, "warn"), (True, "fail")):
            with self.when(banned):
                self.assertEqual(cc._key_level(cert("EC", "P-256")), level)
                self.assertEqual(cc._key_level(cert("Ed25519")), level)
                self.assertEqual(cc._key_level(cert("RSA", bits=2048)), "warn")
                self.assertEqual(cc._key_level(cert("SLH-DSA-SHA2-128s")), "warn")
                self.assertEqual(cc._key_level(cert("EC", "P-384")), "pass")

    def test_classic_groups_and_web_summary(self):
        with self.when(True):
            found = cc._classic_groups_finding(["x25519", "secp256r1"])
            self.assertEqual(found.level, "fail")
            self.assertEqual(cc._classic_groups_finding(["x25519"]).level, "warn")
        st = cc.SiteStatus("a.es", "web", "ok", analysis=cc.Analysis(findings=[
            cc.Finding("warn", "Intercambio PQC", "híbrido activo (X25519MLKEM768), pero sin ML-KEM-1024"), found]))
        self.assertIs(server.pqc_summary(st)["classical"], True)

    def test_ssh(self):
        algs = {"kex": ["sntrup761x25519-sha512", "ecdh-sha2-nistp256", "diffie-hellman-group1-sha1"],
                "hostkey": ["ssh-ed25519", "ssh-dss", "ssh-mldsa65-ed25519@openssh.com"],
                "ciphers": ["aes256-gcm@openssh.com"], "macs": ["hmac-sha2-256"]}
        for banned, level in ((False, "warn"), (True, "fail")):
            with self.when(banned):
                result = cc.assess_ssh("SSH-2.0-t", algs)
            self.assertEqual(findings(result, "Intercambio clásico", "Clave de host elíptica"),
                             [(level, "Intercambio clásico"), (level, "Clave de host elíptica")])
        by_area = {f.area: f for f in result.findings}
        self.assertNotIn("mldsa65", by_area["Clave de host elíptica"].text)
        self.assertIn("sntrup no lo es", by_area["Intercambio PQC"].text)
        self.assertEqual([f.area for f in result.findings if f.urgent],
                         ["Intercambio obsoleto", "Clave de host obsoleta"])
        st = cc.SiteStatus("a.es", "ssh", "ok", analysis=result)
        self.assertEqual(server.pqc_summary(st)["groups"], ["sntrup761x25519-sha512"])

    @needs_pki
    def test_certificate_outliving_p256(self):
        port = fakes.tls_server("ec.pem", "ec.key")
        for date, expected in ((dt.date(2999, 1, 1), []), (dt.date.today() + dt.timedelta(1), ["warn"])):
            with mock.patch.object(cc, "NIST_P256_DATE", date):
                result = analyze(port)
            self.assertEqual([level for level, _ in findings(result, "Vigencia NIST")], expected, date)


class Ports(unittest.TestCase):
    def test_endpoints(self):
        self.assertEqual(cc.endpoints_for("web", None), ((443, "tls"),))
        self.assertEqual(cc.endpoints_for("web", 8443), ((8443, "tls"),))
        self.assertEqual(cc.endpoints_for("smtp", 587), ((587, "starttls"),))
        self.assertEqual(cc.endpoints_for("smtp", 465), ((465, "tls"),))
        self.assertEqual(cc.endpoints_for("imap", 143), ((143, "starttls"),))
        self.assertEqual(cc.endpoints_for("smtp", 2525), ((2525, "tls"), (2525, "starttls")))

    def test_invalid_port(self):
        for bad in (0, 70000, "x", True, 443.5):
            st = cc.evaluate_site("localhost", "web", T, 7, port=bad)
            self.assertIn("puerto no válido", st.error, bad)
        self.assertIsNone(cc.parse_port(""))
        self.assertIsNone(cc.parse_port(None))

    def test_labels_and_messages(self):
        plain = cc.SiteStatus("a.es", "web", "ko", days=3, port=443)
        self.assertEqual(cc._alert_message(plain), "ALERTA: el certificado SSL/TLS de a.es (web) caduca en 3 día(s)")
        explicit = cc.SiteStatus("::1", "web", "ko", days=3, port=8443, custom_port=True)
        self.assertEqual(explicit.label, "[::1]:8443")
        failed = cc.evaluate_site("localhost", "smtp", T, 7, port=1)
        self.assertEqual(failed.label, "localhost:1")

    @needs_pki
    def test_starttls_on_unusual_port(self):
        st = cc.evaluate_site("localhost", "smtp", T, 7, port=fakes.smtp_server())
        self.assertEqual((st.status, st.mode), ("ok", "starttls"), st.error)


class SSH(unittest.TestCase):
    CHACHA = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]

    def assess(self, ciphers, macs=("hmac-sha2-256",), kex=("mlkem768x25519-sha256",)):
        return cc.assess_ssh("SSH-2.0-t", {"kex": list(kex), "hostkey": ["ssh-ed25519"],
                                           "ciphers": list(ciphers), "macs": list(macs)})

    def test_terrapin(self):
        strict = ("mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com")
        self.assertTrue(findings(self.assess(self.CHACHA), "Terrapin"))
        self.assertFalse(findings(self.assess(self.CHACHA, kex=strict), "Terrapin"))
        self.assertFalse(findings(self.assess(["aes256-gcm@openssh.com"]), "Terrapin"))
        self.assertFalse(findings(self.assess(["aes256-cbc"]), "Terrapin"))
        self.assertTrue(findings(self.assess(["aes256-cbc"], ["hmac-sha2-256-etm@openssh.com"]), "Terrapin"))

    def test_none_and_sha1(self):
        result = self.assess(["none", "aes256-gcm@openssh.com"], ["none", "hmac-sha2-256"],
                             ["mlkem768x25519-sha256", "gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g=="])
        for area in ("Cifrado obsoleto", "MAC obsoleto", "Intercambio obsoleto"):
            self.assertEqual(findings(result, area), [("fail", area)])


class Command(unittest.TestCase):
    """Ejecuciones completas del script con un comando de notificación de prueba."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = os.path.join(self.tmp.name, "o.html")
        self.log = os.path.join(self.tmp.name, "notify.log")
        self.notify = os.path.join(self.tmp.name, "notify.sh")
        with open(self.notify, "w") as fh:  # sin shebang a propósito: el shell debe ejecutarlo igual
            fh.write(f'r=no; [ -f "{self.output}" ] && r=si\nprintf "%s | informe=$r\\n" "$*" >> "{self.log}"\n')
        os.chmod(self.notify, 0o755)

    def run_script(self, cfg, *extra):
        cfg.setdefault("output", self.output)
        path = os.path.join(self.tmp.name, "c.json")
        with open(path, "w") as fh:
            json.dump(cfg, fh)
        done = subprocess.run([sys.executable, os.path.join(ROOT, "check_certs.py"), "-c", path, *extra],
                              capture_output=True, text=True, timeout=120)
        sent = []
        if os.path.exists(self.log):
            with open(self.log) as fh:
                sent = fh.read().splitlines()
            os.unlink(self.log)
        return done.returncode, done.stdout + done.stderr, sent

    def notify_cfg(self, **extra):
        return dict({"days": 7, "command": self.notify, "paramMessage": "-m", "paramColor": "-c",
                     "colorKO": "KO", "colorOK": "OK"}, **extra)

    def down(self):
        return [{"site": "localhost", "type": "ssh", "port": fakes.closer()}]

    def test_errors_only_when_enabled(self):
        code, _, sent = self.run_script({"sites": self.down(), "notify": self.notify_cfg()})
        self.assertEqual((code, sent), (0, []))
        code, _, sent = self.run_script({"sites": self.down(), "notify": self.notify_cfg(errors=True)})
        self.assertEqual(len(sent), 1)
        self.assertIn("no se puede comprobar", sent[0])

    def test_summary_after_report_with_color(self):
        code, _, sent = self.run_script({"sites": [], "notify": self.notify_cfg(summary=True)})
        self.assertEqual(code, 0)
        self.assertEqual(sent, ["-c OK -m check_certs: comprobados 0 sitio(s): 0 ok, 0 aviso, 0 crítico(s), "
                                "0 error(es) | informe=si"])
        os.unlink(self.output)
        code, _, sent = self.run_script({"sites": self.down(), "notify": self.notify_cfg(summary=True)})
        self.assertTrue(sent[0].startswith("-c KO ") and "1 error(es)" in sent[0], sent)

    def test_summary_without_ok_color(self):
        cfg = self.notify_cfg(summary=True)
        del cfg["colorOK"]
        _, _, sent = self.run_script({"sites": [], "notify": cfg})
        self.assertTrue(sent[0].startswith("-m "), sent)

    def test_failed_summary_sets_exit_code(self):
        code, _, _ = self.run_script({"sites": [], "notify": self.notify_cfg(command="false", summary=True)})
        self.assertEqual(code, 1)

    @needs_pki
    def test_same_host_on_two_ports(self):
        sites = [{"site": "localhost", "type": "web", "port": fakes.tls_server()},
                 {"site": "localhost", "type": "web", "port": fakes.tls_server()}]
        _, out, sent = self.run_script({"sites": sites, "notify": self.notify_cfg(days=100)})
        self.assertEqual(len(sent), 2, out)
        for site, line in zip(sorted(s["port"] for s in sites), sorted(sent)):
            self.assertIn(f"localhost:{site} (web)", line)

    def test_urgent_only_when_enabled(self):
        weak = fakes.ssh_server(["diffie-hellman-group1-sha1"], ["ssh-dss"])
        sites = [{"site": "localhost", "type": "ssh", "port": weak}]
        _, _, sent = self.run_script({"sites": sites, "notify": self.notify_cfg()})
        self.assertEqual(sent, [])
        _, out, sent = self.run_script({"sites": sites, "notify": self.notify_cfg(),
                                        "checks": {"notifyUrgent": True}})
        self.assertEqual(len(sent), 1, out)
        self.assertIn("hay que retirar ya", sent[0])
        self.assertIn("ssh-dss", sent[0])

    def test_invalid_values(self):
        for bad in ({"timeout": 0}, {"notify": [1]}, {"parallel": 0}, {"parallel": "x"}):
            code, out, _ = self.run_script(dict({"sites": []}, **bad))
            self.assertEqual(code, 1, bad)
            self.assertIn("FATAL", out)
        self.assertEqual(self.run_script({"sites": []}, "-t", "-1")[0], 1)
        self.assertEqual(self.run_script({"sites": [], "notify": {"days": None}})[0], 0)

    def test_ignored_entries_are_reported(self):
        _, out, _ = self.run_script({"sites": ["x", {"Site": "y"}]})
        self.assertEqual(out.count("se ignora"), 2)

    def test_hung_command_is_killed(self):
        start = time.monotonic()
        with mock.patch.object(cc, "NOTIFY_TIMEOUT", 1), contextlib.redirect_stderr(io.StringIO()):
            ok = cc._send_notification({"command": "sleep", "paramColor": "30", "colorKO": "0"}, "m")
        self.assertFalse(ok)
        self.assertLess(time.monotonic() - start, 6)


class Report(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "o.html")

    def read(self):
        with open(self.path, encoding="utf-8") as fh:
            return fh.read()

    def mode(self):
        return stat.S_IMODE(os.stat(self.path).st_mode)

    def test_permissions_are_kept(self):
        umask = os.umask(0o022)
        try:
            cc.write_report(self.path, "uno")
            self.assertEqual(self.mode(), 0o644)
            os.chmod(self.path, 0o640)
            cc.write_report(self.path, "dos")
        finally:
            os.umask(umask)
        self.assertEqual((self.mode(), self.read()), (0o640, "dos"))
        self.assertEqual(os.listdir(self.tmp.name), ["o.html"])

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "necesita root")
    def test_owner_is_kept(self):
        cc.write_report(self.path, "uno")
        os.chown(self.path, 1000, 1000)
        os.chmod(self.path, 0o640)
        cc.write_report(self.path, "dos")
        info = os.stat(self.path)
        self.assertEqual((info.st_uid, info.st_gid, self.mode(), self.read()), (1000, 1000, 0o640, "dos"))

    def test_without_permission_to_chown_writes_in_place(self):
        cc.write_report(self.path, "uno")
        inode = os.stat(self.path).st_ino
        other = os.stat_result((0o100640, inode, 0, 1, 12345, 12345, 3, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            return other if path == os.path.realpath(self.path) else real_stat(path, *args, **kwargs)

        with mock.patch.object(cc.os, "stat", fake_stat), \
                mock.patch.object(cc.os, "chown", side_effect=PermissionError(1, "no")), \
                mock.patch.object(cc.os.path, "exists", os.path.lexists), \
                mock.patch.object(cc.os.path, "isfile", lambda p: True):
            cc.write_report(self.path, "dos")
        self.assertEqual((self.read(), os.stat(self.path).st_ino, os.listdir(self.tmp.name)),
                         ("dos", inode, ["o.html"]))

    def test_symlink_is_kept(self):
        real = os.path.join(self.tmp.name, "real.html")
        cc.write_report(real, "uno")
        os.symlink(real, self.path)
        cc.write_report(self.path, "dos")
        self.assertTrue(os.path.islink(self.path))
        self.assertEqual(self.read(), "dos")

    def test_dev_null(self):
        cc.write_report(os.devnull, "x")
        self.assertFalse(os.path.isfile(os.devnull))

    def test_other_errors_keep_the_old_report(self):
        cc.write_report(self.path, "uno")
        with mock.patch.object(cc.os, "replace", side_effect=OSError(28, "disco lleno")):
            self.assertRaises(OSError, cc.write_report, self.path, "dos")
        self.assertEqual((self.read(), os.listdir(self.tmp.name)), ("uno", ["o.html"]))


class Parallel(unittest.TestCase):
    ADDRESSES = {"a": {"1"}, "b": {"2"}, "c": {"1", "3"}, "d": {"3"}, "e": {"4"}, "f": {"2"}}

    def setUp(self):
        patcher = mock.patch.object(cc, "_addresses", lambda host: set(self.ADDRESSES[host]))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_groups(self):
        self.assertEqual(sorted(cc.group_by_address(list("abcdef"))), [[0, 2, 3], [1, 5], [4]])

    def test_order_and_one_at_a_time_per_machine(self):
        hosts, running, overlaps, peak = list("abcdef"), set(), [], []
        lock = threading.Lock()

        def check(host):
            with lock:
                overlaps.extend(o for o in running if self.ADDRESSES[o] & self.ADDRESSES[host])
                running.add(host)
                peak.append(len(running))
            time.sleep(0.05)
            with lock:
                running.discard(host)
            return host.upper()

        self.assertEqual(list(cc.run_checks(hosts, hosts, check, 4)), list("ABCDEF"))
        self.assertEqual(overlaps, [])
        self.assertGreater(max(peak), 1)
        peak.clear()
        list(cc.run_checks(hosts, hosts, check, 1))
        self.assertEqual(max(peak), 1)


class Quiet(server.Handler):
    def log_message(self, *args):
        pass


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        cls.httpd.daemon_threads = True
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def post(self, data):
        url = f"http://127.0.0.1:{self.port}/certs/api/scan"
        try:
            with urllib.request.urlopen(url, json.dumps(data).encode(), timeout=60) as reply:
                return reply.status, json.load(reply)
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.load(exc)

    def test_bracketed_ipv6(self):
        code, reply = self.post({"site": "[::1]", "type": "ssh", "port": 1})
        self.assertEqual((code, reply["site"]), (200, "::1"))

    def test_option_like_name(self):
        self.assertEqual(self.post({"site": "-oProxyCommand=x", "type": "ssh"})[0], 400)

    def test_negative_content_length(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(b"POST /certs/api/scan HTTP/1.0\r\nContent-Length: -1\r\n\r\n")
            self.assertIn(b" 400 ", sock.recv(200))

    @needs_pki
    def test_port_for_mail(self):
        port = fakes.smtp_server()
        code, reply = self.post({"site": "localhost", "type": "smtp", "port": str(port)})
        self.assertEqual((code, reply["port"], reply["mode"], reply["label"]),
                         (200, port, "starttls", f"localhost:{port}"))


if __name__ == "__main__":
    unittest.main()
