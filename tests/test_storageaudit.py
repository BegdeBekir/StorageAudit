import argparse
import os
import socket
import struct
import threading

from storageaudit import _http as http
from storageaudit import cli

DATA = os.path.join(os.path.dirname(__file__), "data")


# -- a small iSCSI target ---------------------------------------------------------------------------------------

TARGETS = {"iqn.2026-01.test:open": "open", "iqn.2026-01.test:chap": "chap", "iqn.2026-01.test:acl": "acl"}


def target_server(discovery_auth=False, hidden=("iqn.2026-01.test:acl",)):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    log = []

    def recv(c, n):
        b = b""
        while len(b) < n:
            ch = c.recv(n - len(b))
            if not ch:
                raise ConnectionError
            b += ch
        return b

    def reply(c, req, opcode, flags, data=b"", status=0):
        data_p = data + b"\x00" * ((4 - len(data) % 4) % 4)
        r = bytearray(48)
        r[0], r[1] = opcode, flags
        r[5:8] = len(data).to_bytes(3, "big")
        r[8:14] = req[8:14]
        r[14:16] = b"\x00\x01" if opcode == 0x23 and status == 0 else b"\x00\x00"
        r[16:20] = req[16:20]
        r[24:28] = (7).to_bytes(4, "big")
        r[36], r[37] = status >> 8, status & 0xFF
        c.sendall(bytes(r) + data_p)

    def handle(c):
        kind = None
        try:
            while True:
                bhs = recv(c, 48)
                dlen = int.from_bytes(bhs[5:8], "big")
                data = recv(c, dlen + (4 - dlen % 4) % 4)[:dlen]
                kv = dict(x.split("=", 1) for x in data.decode().split("\x00") if "=" in x)
                op = bhs[0] & 0x3F
                log.append((op, bhs[1], kv))
                if op == 0x03:
                    csg = (bhs[1] >> 2) & 3
                    if csg == 0:
                        if kv.get("SessionType") == "Discovery":
                            kind = "chap" if discovery_auth else "open"
                        else:
                            kind = TARGETS.get(kv.get("TargetName"))
                            if kind is None:
                                return reply(c, bhs, 0x23, 0, status=0x0203)
                        if kind == "acl":
                            return reply(c, bhs, 0x23, 0, status=0x0202)
                        if kind == "chap":                    # offered only None: answer with the method we want, no transit
                            reply(c, bhs, 0x23, 0x00, b"AuthMethod=CHAP\x00")
                            return
                        reply(c, bhs, 0x23, 0x81, b"AuthMethod=None\x00")
                    else:
                        reply(c, bhs, 0x23, 0x87, b"HeaderDigest=None\x00DataDigest=None\x00")
                elif op == 0x04:
                    body = b"".join(b"TargetName=%s\x00TargetAddress=127.0.0.1:3260,1\x00" % t.encode() for t in TARGETS if t not in hidden)
                    reply(c, bhs, 0x24, 0x80, body)
                elif op == 0x06:
                    reply(c, bhs, 0x26, 0x80)
                    return
        except (ConnectionError, OSError):
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], log


def test_iscsi_discovery_and_logins():
    port, log = target_server()
    r = cli.iscsi_probe("127.0.0.1", port, 3, extra=("iqn.2026-01.test:acl",))
    assert r["discovery"]["status"] == 0
    got = {t["target"]: t["login"]["status"] for t in r["targets"]}
    assert got == {"iqn.2026-01.test:open": 0, "iqn.2026-01.test:chap": 0x0201, "iqn.2026-01.test:acl": 0x0202}
    first = log[0]
    assert first[0] == 0x03 and first[1] == 0x81 and first[2]["AuthMethod"] == "None" and first[2]["InitiatorName"] == cli.INITIATOR
    assert any(op == 0x06 for op, _, _ in log)                          # sessions are logged out
    assert not any(op not in (0x03, 0x04, 0x06) for op, _, _ in log)    # never a SCSI command


def test_iscsi_discovery_needs_chap():
    port, _ = target_server(discovery_auth=True)
    r = cli.iscsi_probe("127.0.0.1", port, 3)
    assert r["discovery"]["status"] == 0x0201 and r["targets"] == []


def test_not_iscsi():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def http_only():
        c, _ = srv.accept()
        c.recv(100)
        c.sendall(b"HTTP/1.1 400 Bad Request\r\n" + b"x" * 60)
        c.close()
    threading.Thread(target=http_only, daemon=True).start()
    r = cli.iscsi_probe("127.0.0.1", srv.getsockname()[1], 2)
    assert r["discovery"]["status"] == -1


# -- AFP -----------------------------------------------------------------------------------------------------------

def test_netatalk_status_recorded():
    raw = open(os.path.join(DATA, "netatalk_getstatus.bin"), "rb").read()
    info = cli.parse_srvr_info(raw[16:])
    assert info["server"].lower() == "files01" and info["machine"].startswith("Netatalk3")
    assert "No User Authent" in info["uams"] and "DHX2" in info["uams"] and "AFP3.4" in info["afp_versions"]


def test_afp_over_socket(monkeypatch):
    raw = open(os.path.join(DATA, "netatalk_getstatus.bin"), "rb").read()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        req = c.recv(16)
        assert req[1] == 3
        c.sendall(raw)
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    a = cli.afp_status("127.0.0.1", srv.getsockname()[1], 2)
    assert a["server"].lower() == "files01"


# -- NAS consoles --------------------------------------------------------------------------------------------------

QNAP = ("<?xml version=\"1.0\" encoding=\"UTF-8\" ?><QDocRoot version=\"1.0\"><authPassed><![CDATA[0]]></authPassed>"
        "<model><modelName><![CDATA[TS-X53D]]></modelName><displayModelName><![CDATA[TS-453D]]></displayModelName></model>"
        "<firmware><version><![CDATA[5.1.4]]></version><number><![CDATA[2596]]></number><build><![CDATA[20231128]]></build>"
        "</firmware><hostname><![CDATA[NAS01]]></hostname></QDocRoot>")


def test_nas_probe(monkeypatch):
    def req(host, port, path, tls=None, timeout=5, **kw):
        if port == 8080 and path.startswith("/cgi-bin/authLogin.cgi"):
            return http.Response(200, "", [], QNAP.encode())
        if port == 5001 and "SYNO.API.Info" in path:
            return http.Response(200, "", [], b'{"data":{"SYNO.API.Auth":{"maxVersion":7,"minVersion":1,"path":"entry.cgi"}},"success":true}')
        if port == 443 and path == "/":
            return http.Response(200, "", [], b"<html><title>TrueNAS - truenas.local</title></html>")
        raise OSError("closed")
    monkeypatch.setattr(cli.http, "request", req)
    rows = cli.nas_probe("10.0.0.7", 1, set())
    got = {r["product"]: r for r in rows}
    assert got["QNAP QTS / QuTS"]["version"] == "5.1.4 build 20231128" and got["QNAP QTS / QuTS"]["detail"] == "TS-453D, NAS01"
    assert got["Synology DSM"]["version"] == "DSM 7.x" and got["TrueNAS / FreeNAS"]["detail"] == "TrueNAS - truenas.local"


# -- findings ------------------------------------------------------------------------------------------------------

def test_findings():
    rows = [{"host": "h", "port": 3260, "service": "iscsi", "product": "p", "target": "(discovery)", "access": "open", "detail": "3 target(s)"},
            {"host": "h", "port": 3260, "service": "iscsi", "product": "p", "target": "t1", "access": "no authentication", "detail": "a"},
            {"host": "h", "port": 3260, "service": "iscsi", "product": "p", "target": "t2", "access": "initiator not allowed", "detail": "a"},
            {"host": "h", "port": 3260, "service": "iscsi", "product": "p", "target": "t3", "access": "CHAP required", "detail": "a"},
            {"host": "h", "port": 548, "service": "afp", "product": "AFP", "target": "srv", "access": "Cleartxt Passwrd, No User Authent", "detail": "x"},
            {"host": "h", "port": 8080, "service": "nas", "product": "QNAP QTS / QuTS", "version": "4.3.6 build 20190919", "detail": "TS-251"}]
    f = {x.check: x for x in cli.findings(rows)}
    assert set(f) == {"storage-iscsi-noauth", "storage-iscsi-initiator-acl", "storage-iscsi-discovery", "storage-afp-guest",
                      "storage-afp-cleartext", "storage-nas-console"}
    assert f["storage-iscsi-noauth"].severity == "critical" and f["storage-iscsi-noauth"].evidence["targets"] == ["t1"]
    assert "4.3.6" in f["storage-nas-console"].title


def test_probe_skip(monkeypatch):
    monkeypatch.setattr(cli, "iscsi_probe", lambda *a, **k: None)
    monkeypatch.setattr(cli, "afp_status", lambda *a: None)
    monkeypatch.setattr(cli, "nas_probe", lambda *a: [])
    a = argparse.Namespace(timeout=1, skip=["nas"], no_login_test=False, target=[])
    assert cli.probe("h", a) == []
