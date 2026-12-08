import struct

from smbaudit import _aes as aes
from smbaudit import _smb as smb
from smbaudit import cli


def base_row(**kw):
    row = {"host": "10.0.0.5", "port": 445, "dialects": ["2.0.2", "2.1", "3.0", "3.0.2", "3.1.1"], "signing_required": True,
           "smb1": False, "smb1_signing_required": None, "name": "fs", "domain": "corp", "null_session": False, "guest": False,
           "any_user_is_guest": False, "shares": [], "access": {}, "errors": {}}
    row.update(kw)
    return row


def checks(row):
    return {f.check: f.severity for f in cli.findings_for(row)}


def test_hardened_server_has_no_findings():
    assert checks(base_row()) == {}


def test_signing_smb1_old_dialect():
    c = checks(base_row(signing_required=False, smb1=True, smb1_signing_required=False, dialects=["2.0.2", "2.1"]))
    assert c == {"smb-signing-not-required": "medium", "smb1-enabled": "medium", "smb-no-smb3": "low"}


def test_null_guest_and_shares_deduplicated():
    acc = [{"share": "Public", "read": True, "write": True}, {"share": "Finance", "read": True, "write": False},
           {"share": "IPC$", "read": True, "write": False}]
    row = base_row(null_session=True, guest=True, any_user_is_guest=True, access={"anonymous": acc, "guest": acc})
    f = cli.findings_for(row)
    ids = sorted(x.check for x in f)
    assert ids == ["smb-any-user-guest", "smb-guest-access", "smb-null-session", "smb-share-readable-anonymous",
                   "smb-share-writable-anonymous"]
    assert {x.severity for x in f if x.check.startswith("smb-share")} == {"high"}


def test_sysvol_readable_is_low_and_writable_by_user_is_high():
    row = base_row(guest=True, access={"guest": [{"share": "SYSVOL", "read": True, "write": False}],
                                       "user": [{"share": "NETLOGON", "read": True, "write": True}]})
    c = checks(row)
    assert c["smb-share-readable-guest"] == "low" and c["smb-logon-share-writable"] == "high"


def test_admin_user_does_not_flag_sysvol_write():
    row = base_row(access={"user": [{"share": "C$", "read": True, "write": True}, {"share": "SYSVOL", "read": True, "write": True}]})
    assert checks(row) == {"smb-admin-access": "info"}


class FakeClient:
    """tree_connect / maximal_access stand-in: shares -> (share mask, root mask or exception)."""

    def __init__(self, shares):
        self.shares = shares
        self.ids = {}

    def tree_connect(self, name):
        if name.upper() not in self.shares:
            raise smb.SMBError(0xC00000CC, "tree connect")
        share_mask, _ = self.shares[name.upper()]
        tid = len(self.ids) + 1
        self.ids[tid] = name.upper()
        return smb.TreeInfo(name, tid, 1, 0, share_mask)

    def maximal_access(self, tid, path=""):
        root = self.shares[self.ids[tid]][1]
        if isinstance(root, Exception):
            raise root
        return root

    def tree_disconnect(self, tid):
        pass


def test_share_access_uses_file_system_acl():
    c = FakeClient({"SYSVOL": (0x1F01FF, 0x1200A9), "DATA": (0x1F01FF, 0x1F01FF),
                    "LOCKED": (0x1F01FF, smb.SMBError(smb.STATUS_ACCESS_DENIED, "open"))})
    res = {a["share"]: (a["read"], a["write"]) for a in cli.share_access(c, ["SYSVOL", "sysvol", "Data", "Locked", "Missing"])}
    assert res == {"SYSVOL": (True, False), "Data": (True, True), "Locked": (False, False)}


def test_smb3_signing_key_derivation_is_deterministic():
    c = smb.SMB2.__new__(smb.SMB2)
    c.dialect, c.preauth = 0x0302, b"\x00" * 64
    k = c._derive_signing_key(b"\x11" * 16)
    assert len(k) == 16 and k != b"\x11" * 16
    c.dialect = 0x0210
    assert c._derive_signing_key(b"\x11" * 16) == b"\x11" * 16


def test_aes_cmac_rfc4493():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    assert aes.cmac(key, b"").hex() == "bb1d6929e95937287fa37d129b756746"
    assert aes.cmac(key, bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")).hex() == "070a16b46b4d4144f79bdd9dd04a287c"


def test_share_enum_parser_roundtrip():
    def wstr(s):
        b = (s + "\x00").encode("utf-16-le")
        n = len(s) + 1
        out = struct.pack("<III", n, 0, n) + b
        return out + b"\x00" * ((4 - len(out) % 4) % 4)
    entries = [("ADMIN$", 0x80000000, "Remote Admin"), ("Data", 0, "")]
    stub = struct.pack("<II", 1, 1) + struct.pack("<II", 0x20000, len(entries)) + struct.pack("<II", 0x20004, len(entries))
    stub += b"".join(struct.pack("<III", 0x20008, t, 0x2000C) for _, t, _ in entries)
    for n, _, r in entries:
        stub += wstr(n) + wstr(r)
    stub += struct.pack("<III", len(entries), 0, 0)
    shares = smb.parse_share_enum(stub)
    assert [(s.name, s.kind) for s in shares] == [("ADMIN$", "disk (admin)"), ("Data", "disk")]
