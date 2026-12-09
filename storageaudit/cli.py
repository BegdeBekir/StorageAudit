"""StorageAudit — storage networks seen from a normal host, without credentials.

* iSCSI (3260): the target list from a SendTargets discovery session, then one login per target without
  authentication — a target that accepts it hands its disks (often VM datastores or database volumes) to anyone.
  Targets restricted only by initiator name are flagged too: an IQN is a string anyone can send.
* AFP (548): the server's DSIGetStatus reply — server name, software, and the login methods (guest, clear text).
* NAS management interfaces: QNAP (firmware and build leak without login), Synology DSM, TrueNAS, NetApp ONTAP,
  Dell PowerScale / Unity, ASUSTOR, TerraMaster, WD My Cloud.

Nothing is read from a disk: no SCSI command is ever sent; every session is logged out right after the login answer."""
from __future__ import annotations

import asyncio
import html
import json
import os
import re
import socket
import struct

from . import __version__
from . import _core as core
from . import _http as http

INITIATOR = "iqn.2026-01.org.storageaudit:probe"
LOGIN_STATUS = {0x0000: "success", 0x0101: "target moved temporarily", 0x0102: "target moved permanently",
                0x0200: "initiator error", 0x0201: "authentication failure", 0x0202: "authorization failure (not allowed)",
                0x0203: "target not found", 0x0204: "target removed", 0x0207: "missing parameter",
                0x0300: "target error", 0x0301: "service unavailable", 0x0302: "out of resources"}
OPERATIONAL = ["HeaderDigest=None", "DataDigest=None", "MaxRecvDataSegmentLength=65536", "DefaultTime2Wait=2",
               "DefaultTime2Retain=0", "IFMarker=No", "OFMarker=No", "ErrorRecoveryLevel=0"]
NORMAL_KEYS = ["InitialR2T=Yes", "ImmediateData=Yes", "MaxBurstLength=262144", "FirstBurstLength=65536", "MaxConnections=1",
               "DataPDUInOrder=Yes", "DataSequenceInOrder=Yes", "MaxOutstandingR2T=1"]


# --------------------------------------------------------------------------- iSCSI

def keys(text: dict | list) -> bytes:
    items = text if isinstance(text, list) else ["%s=%s" % kv for kv in text.items()]
    data = b"".join(k.encode() + b"\x00" for k in items)
    return data


def parse_keys(data: bytes) -> list:
    return [tuple(x.split("=", 1)) for x in data.decode("utf-8", "replace").split("\x00") if "=" in x]


def pad(data: bytes) -> bytes:
    return data + b"\x00" * ((4 - len(data) % 4) % 4)


class ISCSI:
    """Just enough of an initiator (RFC 7143) to log in without authentication, ask SendTargets and log out."""

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.isid = b"\x40" + os.urandom(3) + b"\x00\x00"
        self.itt, self.cmdsn, self.expstatsn, self.tsih = 1, 1, 0, 0

    def close(self) -> None:
        try:
            self.s.close()
        except OSError:
            pass

    def _recv(self, n: int) -> bytes:
        b = b""
        while len(b) < n:
            ch = self.s.recv(n - len(b))
            if not ch:
                raise ConnectionError("connection closed")
            b += ch
        return b

    def pdu(self) -> tuple[bytes, bytes]:
        bhs = self._recv(48)
        ahs, dlen = bhs[4] * 4, int.from_bytes(bhs[5:8], "big")
        rest = self._recv(ahs + dlen + (4 - dlen % 4) % 4)
        return bhs, rest[ahs:ahs + dlen]

    def login(self, csg: int, nsg: int, data: bytes) -> tuple[int, int, list]:
        """-> (status, flags, keys)."""
        flags = 0x80 | (csg << 2) | nsg
        bhs = struct.pack(">BBBBB3s6sHIHHII16x", 0x43, flags, 0, 0, 0, len(data).to_bytes(3, "big"), self.isid, self.tsih, self.itt,
                          0, 0, self.cmdsn, self.expstatsn)
        self.s.sendall(bhs + pad(data))
        self.itt += 1
        r, d = self.pdu()
        if r[0] & 0x3F != 0x23:
            raise ValueError("not a login response (opcode 0x%02x)" % (r[0] & 0x3F))
        self.tsih = struct.unpack_from(">H", r, 14)[0]
        self.expstatsn = struct.unpack_from(">I", r, 24)[0] + 1
        return (r[36] << 8) | r[37], r[1], parse_keys(d)

    def session(self, session_type: str, target: str = "") -> dict:
        """Security stage with AuthMethod=None, then the operational stage. -> {status, detail, keys}."""
        k = ["InitiatorName=%s" % INITIATOR, "SessionType=%s" % session_type] + (["TargetName=%s" % target] if target else []) + ["AuthMethod=None"]
        st, flags, got = self.login(0, 1, keys(k))
        if st:
            return {"status": st, "detail": LOGIN_STATUS.get(st, "0x%04x" % st), "keys": got}
        am = dict(got).get("AuthMethod", "None")
        if am != "None":
            return {"status": 0x0201, "detail": "authentication required (target answered AuthMethod=%s)" % am, "keys": got}
        if not flags & 0x80 or (flags & 0x03) != 1:                      # target did not let us leave the security stage
            return {"status": 0x0201, "detail": "authentication required (security stage not completed)", "keys": got}
        st, flags, got2 = self.login(1, 3, keys(OPERATIONAL + (NORMAL_KEYS if session_type == "Normal" else [])))
        if st:
            return {"status": st, "detail": LOGIN_STATUS.get(st, "0x%04x" % st), "keys": got + got2}
        return {"status": 0, "detail": "logged in without authentication", "keys": got + got2}

    def send_targets(self) -> list:
        data = keys(["SendTargets=All"])
        bhs = struct.pack(">BBH B3s8sIIII16x", 0x44, 0x80, 0, 0, len(data).to_bytes(3, "big"), b"\x00" * 8, self.itt, 0xFFFFFFFF,
                          self.cmdsn, self.expstatsn)
        self.s.sendall(bhs + pad(data))
        self.itt += 1
        r, d = self.pdu()
        if r[0] & 0x3F != 0x24:
            return []
        self.expstatsn = struct.unpack_from(">I", r, 24)[0] + 1
        out, cur = [], None
        for k, v in parse_keys(d):
            if k == "TargetName":
                cur = {"target": v, "addresses": []}
                out.append(cur)
            elif k == "TargetAddress" and cur is not None:
                cur["addresses"].append(v)
        return out

    def logout(self) -> None:
        try:
            bhs = struct.pack(">BBH B3s8sIHHII16x", 0x46, 0x80, 0, 0, b"\x00\x00\x00", b"\x00" * 8, self.itt, 0, 0, self.cmdsn, self.expstatsn)
            self.s.sendall(bhs)
            self.pdu()
        except (OSError, ValueError, ConnectionError):
            pass


def iscsi_probe(host: str, port: int, timeout: float, login_test: bool = True, limit: int = 64, extra: tuple = ()) -> dict | None:
    try:
        c = ISCSI(host, port, timeout)
    except OSError:
        return None
    out = {"discovery": None, "targets": []}
    try:
        d = c.session("Discovery")
        out["discovery"] = d
        if d["status"] == 0:
            out["targets"] = c.send_targets()[:limit]
            c.logout()
    except (OSError, ValueError, ConnectionError, struct.error) as e:
        if out["discovery"] is None:
            out["discovery"] = {"status": -1, "detail": "no iSCSI answer (%s)" % e, "keys": []}
        return out
    finally:
        c.close()
    known = {t["target"] for t in out["targets"]}
    out["targets"] += [{"target": x, "addresses": [], "given": True} for x in extra if x not in known]
    if login_test:
        for t in out["targets"]:
            try:
                c = ISCSI(host, port, timeout)
            except OSError:
                t["login"] = {"status": -1, "detail": "connect failed"}
                continue
            try:
                r = c.session("Normal", t["target"])
                t["login"] = {"status": r["status"], "detail": r["detail"]}
                if r["status"] == 0:
                    c.logout()
            except (OSError, ValueError, ConnectionError, struct.error) as e:
                t["login"] = {"status": -1, "detail": str(e)}
            finally:
                c.close()
    return out


# --------------------------------------------------------------------------- AFP

def pascal(b: bytes, off: int) -> tuple[str, int]:
    n = b[off]
    return b[off + 1:off + 1 + n].decode("utf-8", "replace"), off + 1 + n


def parse_srvr_info(b: bytes) -> dict:
    mt_off, ver_off, uam_off, _, flags = struct.unpack_from(">HHHHH", b, 0)
    name, _ = pascal(b, 10)
    machine, _ = pascal(b, mt_off)

    def plist(off):
        n, items, o = b[off], [], off + 1
        for _ in range(n):
            s, o = pascal(b, o)
            items.append(s)
        return items
    return {"server": name, "machine": machine, "afp_versions": plist(ver_off), "uams": plist(uam_off), "flags": flags}


def afp_status(host: str, port: int, timeout: float) -> dict | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(struct.pack(">BBHIII", 0, 3, 1, 0, 0, 0))
            hdr = b""
            while len(hdr) < 16:
                ch = s.recv(16 - len(hdr))
                if not ch:
                    return None
                hdr += ch
            if hdr[0] != 1 or hdr[1] != 3:
                return None
            n = struct.unpack_from(">I", hdr, 8)[0]
            body = b""
            while len(body) < n and len(body) < 65536:
                ch = s.recv(n - len(body))
                if not ch:
                    break
                body += ch
        return parse_srvr_info(body)
    except (OSError, struct.error, IndexError):
        return None


# --------------------------------------------------------------------------- NAS consoles

NAS = [
    # (product, ports, path, detector regex on title / body)
    ("QNAP QTS / QuTS", (8080, 443, 80), "/cgi-bin/authLogin.cgi", r"<QDocRoot"),
    ("Synology DSM", (5000, 5001), "/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth", r'"SYNO\.API\.Auth"'),
    ("TrueNAS / FreeNAS", (443, 80), "/", r"<title>[^<]*(TrueNAS|FreeNAS)"),
    ("NetApp ONTAP System Manager", (443,), "/sysmgr/v4/", r"ONTAP|NetApp"),
    ("Dell PowerScale / Isilon", (8080,), "/", r"<title>[^<]*(PowerScale|Isilon|OneFS)"),
    ("Dell Unity Unisphere", (443,), "/", r"<title>[^<]*Unisphere"),
    ("ASUSTOR ADM", (8000, 8001), "/", r"<title>[^<]*ASUSTOR"),
    ("TerraMaster TOS", (8181,), "/", r"<title>[^<]*(TerraMaster|TOS)"),
    ("WD My Cloud", (80, 443), "/", r"<title>[^<]*My ?Cloud"),
]


def nas_probe(host: str, timeout: float, ports: set) -> list:
    out = []
    for product, pp, path, rx in NAS:
        for port in pp:
            if ports and port not in ports:
                continue
            try:
                r = http.request(host, port, path, tls=port in (443, 5001, 8001), timeout=timeout)
            except (OSError, ValueError):
                continue
            if r.status >= 500 or not re.search(rx, r.text[:20000], re.I):
                continue
            row = {"host": host, "port": port, "service": "nas", "product": product, "version": "", "detail": ""}
            if product.startswith("QNAP"):
                def cdata(tag):
                    m = re.search(r"<%s><!\[CDATA\[([^\]]*)\]\]></%s>" % (tag, tag), r.text)
                    return m.group(1) if m else ""
                row["version"] = " ".join(x for x in (cdata("version"), "build " + cdata("build") if cdata("build") else "") if x)
                row["detail"] = ", ".join(x for x in (cdata("displayModelName") or cdata("modelName"), cdata("hostname")) if x)
            elif product.startswith("Synology"):
                try:
                    mv = json.loads(r.text)["data"]["SYNO.API.Auth"]["maxVersion"]
                    row["version"] = "DSM 7.x" if mv >= 7 else "DSM 6.x" if mv >= 4 else "DSM 5.x or older"
                except (ValueError, KeyError, TypeError):
                    pass
            else:
                m = re.search(r"<title>([^<]*)</title>", r.text, re.I)
                row["detail"] = html.unescape(m.group(1)).strip() if m else ""
            out.append(row)
            break
    return out


# --------------------------------------------------------------------------- run

def probe(host: str, args) -> list:
    rows = []
    if "iscsi" not in args.skip:
        r = iscsi_probe(host, 3260, args.timeout, not args.no_login_test or bool(args.target), extra=tuple(args.target))
        if r and r["discovery"] and r["discovery"]["status"] != -1:
            d = r["discovery"]
            rows.append({"host": host, "port": 3260, "service": "iscsi", "product": "iSCSI target portal", "target": "(discovery)",
                         "access": "open" if d["status"] == 0 else d["detail"], "detail": "%d target(s)" % len([t for t in r["targets"] if not t.get("given")])})
            for t in r["targets"]:
                lg = t.get("login", {})
                st = lg.get("status")
                access = "no authentication" if st == 0 else "CHAP required" if st == 0x0201 else \
                    "initiator not allowed" if st == 0x0202 else lg.get("detail", "not tested")
                rows.append({"host": host, "port": 3260, "service": "iscsi", "product": "iSCSI target", "target": t["target"],
                             "access": access, "detail": "given with --target" if t.get("given") else ", ".join(t["addresses"])})
    if "afp" not in args.skip:
        a = afp_status(host, 548, args.timeout)
        if a:
            rows.append({"host": host, "port": 548, "service": "afp", "product": "AFP server", "target": a["server"],
                         "access": ", ".join(a["uams"]), "detail": "%s; %s" % (a["machine"], ", ".join(a["afp_versions"])),
                         "version": a["machine"]})
    if "nas" not in args.skip:
        rows += nas_probe(host, args.timeout, set())
    return rows


def findings(rows: list) -> list[core.Finding]:
    out = []
    hosts = {}
    for r in rows:
        hosts.setdefault(r["host"], []).append(r)
    for host, rs in sorted(hosts.items()):
        tg = [r for r in rs if r["service"] == "iscsi" and r["target"] != "(discovery)"]
        listed = [r for r in tg if r["detail"] != "given with --target"]
        disc = [r for r in rs if r["service"] == "iscsi" and r["target"] == "(discovery)" and r["access"] == "open"]
        open_t = [r["target"] for r in tg if r["access"] == "no authentication"]
        acl_t = [r["target"] for r in tg if r["access"] == "initiator not allowed"]
        if open_t:
            out.append(core.Finding(host, 3260, "storage-iscsi-noauth", "iSCSI targets accept logins without authentication: %s" % ", ".join(open_t),
                                    "critical", "A login without CHAP to %s succeeded (and was logged out at once). Any host can attach "
                                    "these LUNs as local disks: read VM datastores and database files, or overwrite them. Volumes "
                                    "shared this way are often whole virtual machines." % ", ".join(open_t),
                                    {"targets": open_t}, "Require CHAP (better: mutual CHAP) on every target, restrict initiators by "
                                    "IQN and IP, and keep iSCSI on a dedicated storage VLAN unreachable from clients."))
        if acl_t:
            out.append(core.Finding(host, 3260, "storage-iscsi-initiator-acl", "iSCSI targets protected only by initiator name: %s" % ", ".join(acl_t),
                                    "medium", "These targets refuse our initiator name without asking for CHAP: access is decided by "
                                    "the IQN the client sends, which anyone can set (Windows uses iqn.1991-05.com.microsoft:<fqdn>, "
                                    "easy to guess from DNS).", {"targets": acl_t},
                                    "Add CHAP authentication to the IQN restriction and isolate the storage network."))
        if disc and listed:
            out.append(core.Finding(host, 3260, "storage-iscsi-discovery", "iSCSI discovery lists %d target(s) without authentication" % len(listed),
                                    "low", "A SendTargets discovery session without credentials returns the target names: %s."
                                    % ", ".join(r["target"] for r in listed), {"targets": [r["target"] for r in listed]},
                                    "Enable discovery authentication (CHAP for discovery sessions) and filter port 3260."))
        for r in rs:
            if r["service"] == "afp":
                uams = r["access"]
                if "No User Authent" in uams:
                    out.append(core.Finding(host, 548, "storage-afp-guest", "AFP server %s allows guest access" % r["target"], "medium",
                                            "The AFP server (%s) offers the 'No User Authent' login method: volumes with guest access "
                                            "can be mounted by anyone." % r["detail"], {"uams": uams, "server": r["target"]},
                                            "Remove uams_guest.so from the UAM list, or turn off AFP and use SMB 3."))
                if "Cleartxt Passwrd" in uams:
                    out.append(core.Finding(host, 548, "storage-afp-cleartext", "AFP server %s accepts clear-text passwords" % r["target"], "medium",
                                            "The 'Cleartxt Passwrd' login method sends the password unencrypted.", {"uams": uams},
                                            "Remove uams_clrtxt.so; keep DHX2 only."))
            if r["service"] == "nas":
                out.append(core.Finding(host, r["port"], "storage-nas-console", "%s management interface reachable%s" % (
                    r["product"], " (%s)" % r["version"] if r["version"] else ""), "low",
                    "The administration interface of %s answers here%s. NAS appliances are a favourite target of ransomware "
                    "crews (Deadbolt, Qlocker, eCh0raix) through their web interface; it should only be reachable from the "
                    "administrators' network." % (r["product"], " and gives away %s without a login" % ", ".join(x for x in (r["version"], r["detail"]) if x)
                                                  if r["product"].startswith("QNAP") and (r["version"] or r["detail"]) else ""),
                    {k: r[k] for k in ("product", "version", "detail") if r.get(k)},
                    "Restrict the management ports to an admin VLAN, keep the firmware current and disable UPnP / remote access."))
    return out


async def run(args) -> int:
    targets = core.build_targets(args, services=("iscsi", "afp", "http", "https"), ports=(3260, 548, 5000, 5001, 8080))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("storageaudit", __version__, targets=len(hosts))
    core.info("storageaudit: %d host(s)" % len(hosts), args.quiet)
    found = await core.run_all(hosts, lambda h: asyncio.to_thread(probe, h, args), args.concurrency, args.rate, not args.quiet, "hosts")
    rows = [r for rs in found if rs for r in rs]
    report.findings = findings(rows)
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("product", "PRODUCT"), ("target", "TARGET / NAME"), ("access", "ACCESS"),
           ("version", "VERSION"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("storageaudit", "Find iSCSI targets that accept logins without CHAP, AFP servers with guest or clear-text "
                         "logins and NAS management interfaces (QNAP, Synology, TrueNAS, NetApp, ...), without credentials and "
                         "without reading any disk.", __version__,
                         epilog="examples:\n  storageaudit 10.0.20.0/24\n  storageaudit --from portprobe.json -o storage.json\n"
                                "  storageaudit san01 --no-login-test")
    g = p.add_argument_group("checks")
    g.add_argument("--skip", type=lambda s: [x.strip() for x in s.split(",") if x.strip()], default=[],
                   help="skip check groups: iscsi, afp, nas")
    g.add_argument("--no-login-test", action="store_true", help="only list iSCSI targets; do not try a login to each")
    g.add_argument("--target", action="append", default=[], metavar="IQN",
                   help="also test this iSCSI target name (repeatable): targets hidden from discovery by an initiator ACL")
    p.set_defaults(concurrency=32, timeout=5.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
