"""SMBAudit — SMB server configuration audit: signing, SMB1, dialects, null sessions, guest access and share permissions.

Every check is a normal client operation (negotiate, session setup, tree connect, share enumeration over SRVSVC).
Nothing is written: share write access is read from the server's maximal-access answer, not by creating files."""
from __future__ import annotations

import asyncio
import functools
import os
import struct

from . import __version__
from . import _core as core
from . import _smb as smb

ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
COMMON_SHARES = ["ADMIN$", "C$", "D$", "IPC$", "SYSVOL", "NETLOGON", "print$", "Users", "Public", "Share", "Shared", "Data",
                 "Backup", "Backups", "IT", "HR", "Finance", "Software", "Install", "Scans", "Transfer", "Temp", "Common",
                 "Department", "Projects", "Home", "Profiles$", "Deploy", "Apps", "Files", "public", "share", "data"]
DEFAULT_SHARES = {"IPC$", "PRINT$"}


def _status(e: Exception) -> str:
    return "0x%08X" % e.status if isinstance(e, smb.SMBError) else type(e).__name__


def try_session(host: str, port: int, timeout: float, user: str, password: str = "", domain: str = "", nthash: bytes = b""):
    """Logs in and returns (client, session_flags) or (None, error)."""
    c = smb.SMB2(host, port, timeout)
    try:
        c.negotiate(ALL_DIALECTS)
        flags = c.login(user, password, domain, nthash)
        c.enable_signing()
        return c, flags
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
        c.close()
        return None, _status(e)


def share_access(c, names: list[str]) -> list[dict]:
    out = []
    seen = set()
    for name in names:
        if name.upper() in seen:  # share names are case-insensitive
            continue
        seen.add(name.upper())
        try:
            t = c.tree_connect(name)
        except (smb.SMBError, OSError, ConnectionError, struct.error) as e:
            if isinstance(e, smb.SMBError) and e.status == 0xC00000CC:  # BAD_NETWORK_NAME: the share does not exist
                continue
            out.append({"share": name, "read": False, "write": False, "error": _status(e)})
            continue
        entry = {"share": name, "read": t.readable, "write": t.writable, "type": t.share_type, "access_source": "share ACL"}
        if t.share_type == 1:  # disk share: combine with the file-system ACL of the share root
            try:
                mask = c.maximal_access(t.tree_id)
                entry.update(read=bool(mask & (smb.FILE_READ_DATA | smb.GENERIC_READ | smb.GENERIC_ALL)),
                             write=bool(mask & (smb.FILE_WRITE_DATA | smb.FILE_APPEND_DATA | smb.GENERIC_WRITE | smb.GENERIC_ALL)),
                             access_source="share + file system ACL", mask="0x%08X" % mask)
            except (smb.SMBError, OSError, ConnectionError, struct.error) as e:
                if isinstance(e, smb.SMBError) and e.status == smb.STATUS_ACCESS_DENIED:
                    entry.update(read=False, write=False, access_source="share root denied")
        out.append(entry)
        c.tree_disconnect(t.tree_id)
    return out


def enumerate_session(c, wordlist: list[str]) -> tuple[list, list]:
    """(shares from SRVSVC or None, access list)."""
    listed = None
    try:
        listed = [{"name": s.name, "type": s.kind, "comment": s.remark} for s in c.list_shares()]
        names = [s["name"] for s in listed if "ipc" not in s["type"]]
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError):
        names = wordlist
    return listed, share_access(c, names)


def audit_host(host: str, args) -> dict | None:
    port = args.smb_port
    d = smb.probe_dialects(host, port, args.timeout)
    s1 = smb.smb1_probe(host, port, args.timeout, False) if not args.no_smb1 else None
    if not d["dialects"] and not (s1 and s1.supported):
        return None
    row = {"host": host, "port": port, "dialects": d["dialects"], "signing_required": d["signing_required"],
           "smb1": bool(s1 and s1.supported), "smb1_signing_required": s1.signing_required if s1 and s1.supported else None,
           "name": "", "domain": "", "null_session": None, "guest": None, "any_user_is_guest": None, "shares": [],
           "access": {}, "errors": {}}
    try:
        with smb.SMB2(host, port, args.timeout) as c:
            c.negotiate(ALL_DIALECTS)
            ch = c.challenge_only().as_dict()
            row["name"] = ch["dns_name"] or ch["netbios_name"]
            row["domain"] = ch["dns_domain"] or ch["netbios_domain"]
            row["os_version"] = ch["os_version"]
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError):
        pass
    sessions = []
    if not args.no_anonymous:
        c, r = try_session(host, port, args.timeout, "")
        row["null_session"] = c is not None
        if c:
            sessions.append(("anonymous", c))
        else:
            row["errors"]["anonymous"] = r
        c, r = try_session(host, port, args.timeout, "guest", "")
        row["guest"] = bool(c and r & smb.SESSION_IS_GUEST)
        if c and row["guest"]:
            sessions.append(("guest", c))
        elif c:
            c.close()
        else:
            row["errors"]["guest"] = r
        c, r = try_session(host, port, args.timeout, "pt" + os.urandom(4).hex(), os.urandom(6).hex())
        row["any_user_is_guest"] = bool(c)
        if c:
            c.close()
    if args.user is not None:
        nthash = bytes.fromhex(args.hashes.split(":")[-1]) if args.hashes else b""
        c, r = try_session(host, port, args.timeout, args.user, args.password or "", args.domain or "", nthash)
        if c:
            sessions.append(("user", c))
            row["user_login"] = "guest" if r & smb.SESSION_IS_GUEST else "ok"
        else:
            row["user_login"] = "failed " + r
    wordlist = COMMON_SHARES + [s for s in (args.share or [])]
    for label, c in sessions:
        try:
            listed, access = enumerate_session(c, wordlist)
            if listed is not None and not row["shares"]:
                row["shares"] = listed
            row["access"][label] = access
        finally:
            c.close()
    def names(labels, key):
        return sorted({a["share"] for lb in labels for a in row["access"].get(lb, []) if a[key] and a["share"].upper() not in DEFAULT_SHARES})
    row["readable"] = names(("anonymous", "guest"), "read")
    row["writable"] = names(("anonymous", "guest"), "write")
    if "user" in row["access"]:
        row["user_readable"] = names(("user",), "read")
        row["user_writable"] = names(("user",), "write")
    return row


def findings_for(row: dict) -> list[core.Finding]:
    h, p = row["host"], row["port"]
    out = []
    if row["signing_required"] is False:
        out.append(core.Finding(h, p, "smb-signing-not-required", "SMB signing not required", "medium",
                                "The server negotiates SMB2/3 without requiring signatures. Any NTLM authentication captured or "
                                "coerced on the network can be relayed to this host (ntlmrelayx-style) to run commands or read "
                                "files as the relayed user.", {"dialects": row["dialects"], "signing_required": False},
                                "Require signing: GPO 'Microsoft network server: Digitally sign communications (always)' = Enabled "
                                "(Set-SmbServerConfiguration -RequireSecuritySignature $true); on Samba 'server signing = mandatory'."))
    if row["smb1"]:
        out.append(core.Finding(h, p, "smb1-enabled", "SMBv1 enabled", "medium",
                                "The server still accepts SMB1 (NT LM 0.12)%s. SMB1 lacks pre-authentication integrity and is the "
                                "protocol used by EternalBlue-class worms." % (" without signing" if row["smb1_signing_required"] is False else ""),
                                {"smb1_signing_required": row["smb1_signing_required"]},
                                "Disable SMB1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false; Samba: 'server min protocol = SMB2')."))
    if row["dialects"] and row["dialects"][-1] in ("2.0.2", "2.1"):
        out.append(core.Finding(h, p, "smb-no-smb3", "No SMB 3.x support", "low",
                                "Highest dialect is %s: no encryption and no pre-authentication integrity." % row["dialects"][-1],
                                {"dialects": row["dialects"]}, "Upgrade the server / enable SMB 3.x."))
    if row["null_session"]:
        listed = "the share list" if row["shares"] and row["access"].get("anonymous") is not None else "IPC$"
        out.append(core.Finding(h, p, "smb-null-session", "Anonymous (null) SMB session allowed", "medium",
                                "An empty username and password are accepted, giving access to %s. Null sessions allow user, group "
                                "and policy enumeration over RPC on domain controllers and older servers." % listed, {},
                                "Set RestrictAnonymous / RestrictNullSessAccess, remove pipes from NullSessionPipes; Samba: 'restrict anonymous = 2'."))
    if row["guest"]:
        out.append(core.Finding(h, p, "smb-guest-access", "Guest SMB logon allowed", "medium",
                                "The guest account can log on without a password. Windows blocks insecure guest logons by default "
                                "since Windows 10 1709 / Server 2019 because they cannot be signed.", {},
                                "Disable the Guest account and 'map to guest'; Windows: AllowInsecureGuestAuth = 0."))
    if row["any_user_is_guest"]:
        out.append(core.Finding(h, p, "smb-any-user-guest", "Any username / password is accepted (mapped to guest)", "medium",
                                "A random username with a random password logged on. Typical of Samba 'map to guest = Bad User'.", {},
                                "Set 'map to guest = Never' (Samba) or disable guest fallback."))
    reported = {}  # share -> "write" / "read" already reported by an earlier (weaker) session
    for label in ("anonymous", "guest"):
        for a in row["access"].get(label, []):
            key = a["share"].upper()
            if key in DEFAULT_SHARES or reported.get(key) == "write" or (reported.get(key) == "read" and not a["write"]):
                continue
            if a["write"] or a["read"]:
                reported[key] = "write" if a["write"] else "read"
            if a["write"]:
                out.append(core.Finding(h, p, "smb-share-writable-%s" % label, "Share \\\\%s\\%s writable without credentials (%s)" % (h, a["share"], label),
                                        "high", "The %s session gets write access to %s (maximal access mask). Anyone on the network "
                                        "can plant files: malicious shortcuts (.lnk/.url/.scf) to capture NTLM hashes, scripts other users "
                                        "run, or tampered software." % (label, a["share"]), {"share": a["share"], "session": label},
                                        "Remove Everyone / Guest / ANONYMOUS LOGON from the share and NTFS permissions."))
            elif a["read"]:
                sev = "low" if a["share"].upper() in ("SYSVOL", "NETLOGON") else "high" if label == "anonymous" else "medium"
                out.append(core.Finding(h, p, "smb-share-readable-%s" % label, "Share \\\\%s\\%s readable without credentials (%s)" % (h, a["share"], label),
                                        sev, "The %s session can read %s. Check it for documents, scripts, backups and credentials "
                                        "(see ShareSecrets)." % (label, a["share"]), {"share": a["share"], "session": label},
                                        "Restrict the share to the groups that need it."))
    user_acc = row["access"].get("user", [])
    is_admin = any(a["share"].upper() in ("C$", "ADMIN$") and a["read"] for a in user_acc)
    for a in user_acc:
        if a["share"].upper() in ("SYSVOL", "NETLOGON") and a["write"] and not is_admin:
            out.append(core.Finding(h, p, "smb-logon-share-writable", "%s writable by a non-admin account" % a["share"], "high",
                                    "The account given with -u (no administrative share access) can write to %s. Logon scripts and "
                                    "Group Policy files there run on every domain computer, so write access means code execution "
                                    "across the domain." % a["share"], {"share": a["share"], "mask": a.get("mask", "")},
                                    "Restore the default ACL: Authenticated Users read & execute only; write for Domain Admins / SYSTEM."))
        if a["share"].upper() in ("C$", "ADMIN$") and a["read"]:
            out.append(core.Finding(h, p, "smb-admin-access", "Supplied account has local admin rights (%s readable)" % a["share"], "info",
                                    "The credentials given with -u can open the administrative share %s." % a["share"], {"share": a["share"]},
                                    "Expected only for administrators; review local Administrators membership."))
    return out


async def run(args) -> int:
    targets = core.build_targets(args, services=("smb", "microsoft-ds", "netbios-ssn"), ports=(445, 139))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("smbaudit", __version__, targets=len(hosts))
    core.info("smbaudit: %d host(s)" % len(hosts), args.quiet)
    rows = await core.run_all(hosts, functools.partial(audit_host, args=args), args.concurrency, args.rate, not args.quiet, "smb")
    rows = [r for r in rows if r]
    for r in rows:
        report.findings.extend(findings_for(r))
        r["max_dialect"] = r["dialects"][-1] if r["dialects"] else ("SMB1 only" if r["smb1"] else "")
        r["null"] = "yes" if r["null_session"] else "no" if r["null_session"] is False else ""
        r["guest_s"] = "yes" if r["guest"] else "any user" if r["any_user_is_guest"] else "no" if r["guest"] is False else ""
    report.results = rows
    cols = COLUMNS if args.user is not None else COLUMNS[:-2]
    core.write_report(report, args, cols)
    return 0


COLUMNS = [("host", "HOST"), ("name", "NAME"), ("domain", "DOMAIN"), ("max_dialect", "MAX DIALECT"), ("signing_required", "SIGNING REQ"),
           ("smb1", "SMB1"), ("null", "NULL SESS"), ("guest_s", "GUEST"), ("readable", "READABLE (no creds)"), ("writable", "WRITABLE (no creds)"),
           ("user_readable", "READABLE (-u)"), ("user_writable", "WRITABLE (-u)")]


def parser():
    p = core.base_parser("smbaudit", "Audit SMB servers: signing, SMB1, dialects, null sessions, guest access, readable and writable "
                         "shares — anonymously or with an account.", __version__,
                         epilog="examples:\n  smbaudit 10.0.0.0/24\n  smbaudit --from scan.json -o smb.json -o smb.md\n"
                                "  smbaudit 10.0.0.5 -u alice -p 'Passw0rd' -d CORP      # share access of a normal user\n"
                                "  smbaudit 10.0.0.0/24 --format csv > signing.csv")
    g = p.add_argument_group("checks")
    g.add_argument("--smb-port", type=int, default=445, help="SMB port (default 445)")
    g.add_argument("--no-smb1", action="store_true", help="skip the SMB1 probe")
    g.add_argument("--no-anonymous", action="store_true", help="skip null-session and guest tests")
    g.add_argument("--share", action="append", help="extra share name to try when enumeration is denied (repeatable)")
    a = p.add_argument_group("credentials (optional)")
    a.add_argument("-u", "--user", help="also test with this account (share access of a normal user, admin shares)")
    a.add_argument("-p", "--password", help="password for -u")
    a.add_argument("-d", "--domain", default="", help="domain for -u")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT) instead of a password")
    p.set_defaults(concurrency=32, timeout=5.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
