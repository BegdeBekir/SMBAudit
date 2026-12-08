# SMBAudit

[![CI](https://github.com/BegdeBekir/SMBAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/SMBAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Audit SMB servers: signing, SMBv1, dialects, null sessions, guest access and readable / writable shares — anonymously or with an account.**

SMB is where most internal tests find their first foothold: servers that do not require signing (NTLM relay targets),
SMBv1 still enabled, null sessions on domain controllers, guest logons, and shares that anyone can read or write.
SMBAudit checks all of it per host in one pass, with its own small SMB2/3 client (no impacket, no Samba tools).

Share permissions are reported as they really are: the tool asks the server for the *effective* access on the share
root (share ACL and NTFS ACL combined) instead of trusting the share-level "Everyone: Full Control" that Windows
often shows. With `-u` it repeats the share checks as a normal domain user, which shows what any employee can reach,
and flags SYSVOL / NETLOGON write access for non-admins.

Step **6** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `smb-signing-not-required` | medium | SMB2/3 signing not required: the host is an NTLM relay target |
| `smb1-enabled` | medium | SMBv1 accepted (and whether SMB1 signing is off) |
| `smb-no-smb3` | low | Highest dialect 2.0.2 / 2.1: no encryption, no pre-auth integrity |
| `smb-null-session` | medium | Empty username and password accepted (IPC$, RPC enumeration) |
| `smb-guest-access` | medium | The Guest account logs on without a password |
| `smb-any-user-guest` | medium | A random username / password is accepted and mapped to guest |
| `smb-share-readable-anonymous / -guest` | high / medium (SYSVOL, NETLOGON: low) | Share contents readable without credentials |
| `smb-share-writable-anonymous / -guest` | high | Share writable without credentials (NTLM-capture shortcuts, tampered scripts) |
| `smb-logon-share-writable` | high | SYSVOL or NETLOGON writable by the non-admin account given with -u |
| `smb-admin-access` | info | The account given with -u opens C$ / ADMIN$ (local administrator) |

## How it works

Per host, all over TCP 445:

1. **Dialects and signing** — one NEGOTIATE per dialect (2.0.2 … 3.1.1, with the 3.1.1 negotiate contexts) records which
   are accepted and whether the server *requires* signing. SMB1 is probed separately.
2. **Sessions** — NTLM session setup as anonymous, as `guest` with an empty password, and as a random user; plus the
   account from `-u` (password or NT hash). Authenticated sessions are signed (HMAC-SHA256 for 2.x, AES-CMAC with the
   SP800-108 key derivation and the 3.1.1 pre-authentication hash for 3.x), so signing-required servers work.
3. **Shares** — NetShareEnum over the SRVSVC pipe; when that is denied, a list of common share names is tried.
4. **Access** — TREE_CONNECT, then a CREATE of the share root with only FILE_READ_ATTRIBUTES and the
   `MxAc` (maximal access) context: the server returns the effective rights of the session. Nothing is created or written.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/SMBAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/SMBAudit/releases/latest) and `pip install` it. Without installing: `python -m smbaudit …` from a checkout.

## Usage

```bash
# a subnet
smbaudit 10.0.0.0/24

# SMB hosts from PortProbe, report files
smbaudit --from scan.json -o smb.json -o smb.md

# what a normal domain user can read and write
smbaudit --from scan.json -u alice -p 'Summer2026!' -d CORP

# pass-the-hash for the authenticated checks
smbaudit 10.0.0.5 -u svc_backup -H aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c

# only the relay-target list
smbaudit 10.0.0.0/16 --no-anonymous --format csv > signing.csv
```

Example output (from the [test lab](#tested-against)):

```text
HOST        NAME            DOMAIN     MAX DIALECT  SIGNING REQ  SMB1  NULL SESS  GUEST  READABLE (no creds)  WRITABLE (no creds)
----------  --------------  ---------  -----------  -----------  ----  ---------  -----  -------------------  -------------------
10.77.0.10  dc01.lab.local  lab.local  3.1.1        yes          no    yes        no
10.77.0.20  files01         FILES01    3.1.1        no           yes   yes        yes    finance, public      public
10.77.0.21  files02         FILES02    3.1.1        yes          no    yes        no

SEVERITY  TARGET          FINDING
--------  --------------  -------------------------------------------------------------------
HIGH      10.77.0.20:445  Share \\10.77.0.20\public writable without credentials (anonymous)
HIGH      10.77.0.20:445  Share \\10.77.0.20\finance readable without credentials (anonymous)
MEDIUM    10.77.0.10:445  Anonymous (null) SMB session allowed
MEDIUM    10.77.0.20:445  SMB signing not required
MEDIUM    10.77.0.20:445  SMBv1 enabled
MEDIUM    10.77.0.20:445  Guest SMB logon allowed
MEDIUM    10.77.0.20:445  Any username / password is accepted (mapped to guest)
```

### Tool options

| Option | Meaning |
|---|---|
| `-u USER / -p PASS / -d DOMAIN` | also test with this account |
| `-H [LM:]NT` | NT hash instead of a password |
| `--no-anonymous` | skip the null-session, guest and random-user tests |
| `--no-smb1` | skip the SMB1 probe |
| `--share NAME` | extra share name to try when share enumeration is denied (repeatable) |
| `--smb-port N` | SMB port (default 445) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -p 445 -o scan.json
smbaudit --from scan.json -o smb.json
sharesecrets --from smb.json     # look inside the readable shares
```

## Safety

Read-only. Logons use the credentials you give (or none); there is no password guessing. Share write access is read
from the server's maximal-access answer on a read-attributes open: no file is created, renamed or deleted. Use `-u` only
with an account you were given for the test, and mind the domain's lockout policy when a password is wrong.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. SMBAudit found the SMB1 / signing-off file server, its anonymous-writable `public` and anonymous-readable `finance` shares, the guest fallback, and the null sessions; with a normal domain user SYSVOL was correctly read-only, and the SMB3-only signing-required server was audited with AES-CMAC signing.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | **SMBAudit** | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |

## License

MIT — see [LICENSE](LICENSE).
