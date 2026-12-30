"""ONC RPC and what NFS is made of: the port mapper (RFC 1833), MOUNT and NFS
version 3 (RFC 1813), and of version 4 (RFC 7530, RFC 8881) the operations by
which a client finds, reads and changes files."""

from __future__ import annotations

from typing import Any, NamedTuple, Optional, Union

from .utils import whole_number

PORTMAP, NFS, MOUNT = 100000, 100003, 100005
PROGRAMS = {
    PORTMAP: "port mapper", 100001: "rstatd", 100002: "rusersd", NFS: "NFS", 100004: "NIS", MOUNT: "mount", 100007: "ypbind", 100008: "walld",
    100011: "rquotad", 100012: "sprayd", 100021: "lock manager", 100024: "status monitor", 100068: "cmsd", 100083: "ttdbserverd", 100227: "NFS ACL",
    100232: "sadmind",
}
PROCEDURES = {
    PORTMAP: ("NULL", "SET", "UNSET", "GETPORT", "DUMP", "CALLIT"), MOUNT: ("NULL", "MNT", "DUMP", "UMNT", "UMNTALL", "EXPORT"),
    NFS: (
        "NULL", "GETATTR", "SETATTR", "LOOKUP", "ACCESS", "READLINK", "READ", "WRITE", "CREATE", "MKDIR", "SYMLINK", "MKNOD", "REMOVE", "RMDIR",
        "RENAME", "LINK", "READDIR", "READDIRPLUS", "FSSTAT", "FSINFO", "PATHCONF", "COMMIT"),
}
_OPERATIONS = {
    3: "ACCESS", 4: "CLOSE", 5: "COMMIT", 6: "CREATE", 9: "GETATTR", 10: "GETFH", 11: "LINK", 15: "LOOKUP", 16: "LOOKUPP", 18: "OPEN",
    22: "PUTFH", 23: "PUTPUBFH", 24: "PUTROOTFH", 25: "READ", 26: "READDIR", 27: "READLINK", 28: "REMOVE", 29: "RENAME", 30: "RENEW",
    31: "RESTOREFH", 32: "SAVEFH", 33: "SECINFO", 34: "SETATTR", 35: "SETCLIENTID", 36: "SETCLIENTID_CONFIRM", 38: "WRITE",
    42: "EXCHANGE_ID", 43: "CREATE_SESSION",
    44: "DESTROY_SESSION", 52: "SECINFO_NO_NAME", 53: "SEQUENCE", 57: "DESTROY_CLIENTID", 58: "RECLAIM_COMPLETE",
}
DENIED = frozenset({"access denied", "not permitted", "user not accepted"})
_STATUS = {
    1: "not permitted", 2: "no such file", 5: "I/O error", 13: "access denied", 17: "exists already", 18: "other file system", 20: "not a directory",
    21: "is a directory", 22: "invalid", 27: "too large", 28: "no space left", 30: "read-only", 63: "name too long", 66: "not empty",
    69: "over quota", 70: "stale handle", 10001: "bad handle", 10004: "not supported", 10006: "server fault", 10008: "try later",
    10016: "wrong security",
}
_ACCEPTED = {1: "program not there", 2: "version not there", 3: "procedure not there", 4: "arguments not understood", 5: "system error"}
_HANDLE, _NAME = 128, 4096
_LARGEST = 1 << 24
SECOND = 3  # the version of the port mapper from which it answers with addresses


class Xdr:
    """A reader of XDR (RFC 4506); reading past the end raises IndexError."""

    __slots__ = ("data", "at")

    def __init__(self, data: bytes, at: int = 0) -> None:
        self.data, self.at = data, at

    def skip(self, size: int) -> None:
        self.at += size
        if self.at > len(self.data):
            raise IndexError

    def u32(self) -> int:
        self.skip(4)
        return int.from_bytes(self.data[self.at - 4 : self.at], "big")

    def u64(self) -> int:
        self.skip(8)
        return int.from_bytes(self.data[self.at - 8 : self.at], "big")

    def opaque(self, most: int = _LARGEST) -> bytes:
        size = self.u32()
        if size > most:
            raise ValueError
        begin = self.at
        self.skip(size)
        self.at += -size % 4
        return self.data[begin : begin + size]

    def string(self) -> str:
        return self.opaque(_NAME).decode("utf-8", errors="replace")

    def bitmap(self) -> set[int]:
        return {32 * word + bit for word in range(min(self.u32(), 8)) for bits in (self.u32(),) for bit in range(32) if bits >> bit & 1}


class RpcCall(NamedTuple):
    xid: int
    program: int
    version: int
    procedure: int
    user: Optional[int]  # that the client claims (AUTH_SYS)
    group: Optional[int]
    machine: str  # its own name for itself
    sealed: bool  # by Kerberos
    body: Xdr

    @property
    def name(self) -> str:
        if self.program == NFS and self.version == 4:
            return "COMPOUND" if self.procedure == 1 else "NULL"
        names = PROCEDURES.get(self.program, ()) if self.program != NFS or self.version == 3 else ()
        return names[self.procedure] if self.procedure < len(names) else "NULL" if self.procedure == 0 else f"procedure {self.procedure}"


class RpcReply(NamedTuple):
    xid: int
    refusal: str  # "" when the call was taken
    body: Xdr


def is_call(data: bytes, at: int) -> bool:
    """Whether a call to one of the known programs starts at ``at`` (which
    is behind the mark of a record)."""
    return data[at + 4 : at + 14] == b"\0\0\0\0\0\0\0\2\0\1" and int.from_bytes(data[at + 12 : at + 16], "big") in PROGRAMS


def read(data: bytes) -> Optional[Union[RpcCall, RpcReply]]:
    try:
        x = Xdr(data)
        xid, kind = x.u32(), x.u32()
        if kind == 0:
            version, program, program_version, procedure, flavor = (x.u32() for _ in range(5))
            if version != 2:
                return None
            credential = Xdr(x.opaque(400))
            x.u32()
            x.opaque(400)
            user, group, machine, sealed = None, None, "", False
            if flavor == 1:
                credential.u32()
                machine, user, group = credential.string(), credential.u32(), credential.u32()
            elif flavor == 6:  # Kerberos: version, step, number, service
                _version, step, _number, service = (credential.u32() for _ in range(4))
                sealed = service == 3 or step != 0
                if service == 2 and not sealed:  # signed: the arguments stand in an opaque behind their number
                    x = Xdr(x.opaque(), 4)
            return RpcCall(xid, program, program_version, procedure, user, group, machine, sealed, x)
        if kind != 1:
            return None
        if x.u32():
            return RpcReply(xid, "user not accepted" if x.u32() == 1 else "version of RPC not there", x)
        x.u32()
        x.opaque(400)
        state = x.u32()
        return RpcReply(xid, _ACCEPTED.get(state, f"error {state}") if state else "", x)
    except (IndexError, ValueError):
        return None


def record_size(data: bytes) -> Optional[int]:
    """How long the record is that a TCP stream goes on with, the marks of its
    fragments included (RFC 5531, 11)."""
    if len(data) < 12:
        return None
    if int.from_bytes(data[8:12], "big") > 1:
        return 0
    at = 0
    while len(data) >= at + 4:
        mark = int.from_bytes(data[at : at + 4], "big")
        size = mark & 0x7FFFFFFF
        if not at and size < 8 or at + size > _LARGEST:
            return 0
        at += 4 + size
        if mark >> 31:
            return at
    return None


def record_body(data: bytes) -> bytes:
    out, at = [], 0
    while at + 4 <= len(data):
        size = int.from_bytes(data[at : at + 4], "big") & 0x7FFFFFFF
        out.append(data[at + 4 : at + 4 + size])
        at += 4 + size
    return b"".join(out)


def status_text(number: int) -> str:
    return _STATUS.get(number, f"error {number}") if number else ""


# --- the port mapper and MOUNT


def listed(x: Xdr, most: int = 4096):
    """The entries of a list whose members each say whether another follows."""
    for _ in range(most):
        if not x.u32():
            return
        yield x


def asked_service(call: RpcCall) -> tuple[int, int, str]:
    """(program, version, protocol) that the port mapper is asked for."""
    program, version = call.body.u32(), call.body.u32()
    if call.version < SECOND:
        return program, version, {6: "TCP", 17: "UDP"}.get(call.body.u32(), "")
    return program, version, call.body.string().upper()


def _port_behind(address: str) -> int:
    """The port of an address like 10.0.0.1.8.1, 2049 here."""
    high, low = (whole_number(part, 3) for part in address.split(".")[-2:]) if address.count(".") > 1 else (None, None)
    return high * 256 + low if high is not None and low is not None else 0


def told_port(version: int, x: Xdr) -> int:
    return x.u32() if version < SECOND else _port_behind(x.string())


def told_services(version: int, x: Xdr) -> list[tuple[int, int, str, int]]:
    """All that a port mapper knows: (program, version, protocol, port)."""
    out = []
    for entry in listed(x):
        program, number = entry.u32(), entry.u32()
        if version < SECOND:
            out.append((program, number, {6: "TCP", 17: "UDP"}.get(entry.u32(), ""), entry.u32()))
        else:
            protocol, address = entry.string().upper(), entry.string()
            entry.string()
            out.append((program, number, protocol, _port_behind(address)))
    return out


def told_exports(x: Xdr) -> list[tuple[str, list[str]]]:
    """(path, who may mount it) of every export; nobody named is everybody."""
    return [(entry.string(), [group.string() for group in listed(entry)]) for entry in listed(x)]


# --- NFS version 3: what a call names and what its answer adds


def _settings3(x: Xdr) -> dict[str, int]:
    out = {name: x.u32() for name in ("mode", "uid", "gid") if x.u32()}
    if x.u32():
        out["size"] = x.u64()
    for _ in range(2):  # the times
        if x.u32() == 2:
            x.skip(8)
    return out


def _attributes3(x: Xdr) -> dict[str, int]:
    _kind, mode, _links, uid, _gid = (x.u32() for _ in range(5))
    x.skip(64)
    return {"mode": mode, "uid": uid}


def _after3(x: Xdr) -> dict[str, int]:
    return _attributes3(x) if x.u32() else {}


def _changed3(x: Xdr) -> dict[str, int]:
    if x.u32():
        x.skip(24)
    return _after3(x)


def arguments3(name: str, x: Xdr) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        if name == "NULL":
            return out
        out["at"] = x.opaque(_HANDLE)
        if name in ("LOOKUP", "CREATE", "MKDIR", "SYMLINK", "MKNOD", "REMOVE", "RMDIR", "RENAME"):
            out["name"] = x.string()
        if name == "CREATE":
            out["set"] = _settings3(x) if x.u32() < 2 else {}
        elif name in ("MKDIR", "SETATTR", "SYMLINK"):
            out["set"] = _settings3(x)
            if name == "SYMLINK":
                out["target"] = x.string()
        elif name in ("RENAME", "LINK"):
            out["to"], out["new"] = x.opaque(_HANDLE), x.string()
        elif name in ("READ", "WRITE"):
            x.u64()
            out["size"] = x.u32()
    except (IndexError, ValueError):
        pass  # the capture holds no more of it
    return out


def result3(name: str, x: Xdr) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        if name == "LOOKUP":
            out["handle"] = x.opaque(_HANDLE)
        elif name in ("CREATE", "MKDIR", "SYMLINK", "MKNOD"):
            if x.u32():
                out["handle"] = x.opaque(_HANDLE)
            out["is"] = _after3(x)
        elif name == "SETATTR":
            out["is"] = _changed3(x)
        elif name == "READ":
            out["is"] = _after3(x)
            out["size"] = x.u32()
        elif name == "WRITE":
            out["is"] = _changed3(x)
            out["size"] = x.u32()
    except (IndexError, ValueError):
        pass
    return out


# --- NFS version 4: a call holds several operations, each on the current file

_STATE, _CHANGE = 16, 20
# How long the attributes are, but for those that are texts (36 and 37, the owner and the group), handles (19) or sets (0).
_LENGTHS = {
    1: 4, 2: 4, 3: 8, 4: 8, 5: 4, 6: 4, 7: 4, 8: 16, 9: 4, 10: 4, 11: 4, 13: 4, 15: 4, 16: 4, 17: 4, 18: 4, 20: 8, 21: 8, 22: 8, 23: 8, 26: 4,
    27: 8, 28: 4, 29: 4, 30: 8, 31: 8, 33: 4, 34: 4, 35: 4, 41: 8, 42: 8, 43: 8, 44: 8, 45: 8, 47: 12, 51: 12, 52: 12, 53: 12, 55: 8,
}


def _attributes4(x: Xdr) -> dict[str, Any]:
    """Mode, owner, group and size among the attributes of a file, as far as the
    length of those before them is known."""
    given, values = sorted(x.bitmap()), Xdr(x.opaque())
    out: dict[str, Any] = {}
    try:
        for number in given:
            if number == 4:
                out["size"] = values.u64()
            elif number == 33:
                out["mode"] = values.u32()
            elif number in (36, 37):
                out["uid" if number == 36 else "gid"] = values.string()
            elif number in (48, 54):  # the times a client sets
                values.skip(12 if values.u32() else 0)
            elif number == 0:
                values.bitmap()
            elif number == 19:
                values.opaque(_HANDLE)
            else:
                values.skip(_LENGTHS[number])
    except (IndexError, KeyError, ValueError):
        pass
    return out


def _open4(x: Xdr) -> dict[str, Any]:
    out: dict[str, Any] = {}
    x.u32()
    out["access"] = x.u32() & 3  # read 1, write 2
    x.skip(4 + 8)
    x.opaque()
    if x.u32():
        out["creates"] = True
        how = x.u32()
        if how >= 2:
            x.skip(8)
        if how != 2:
            out["set"] = _attributes4(x)
    claim = x.u32()
    if claim in (2, 5):
        x.skip(_STATE)
    elif claim == 1:
        x.skip(4)
    if claim in (0, 2, 3):
        out["name"] = x.string()
    return out


def _argument4(name: str, x: Xdr) -> dict[str, Any]:
    if name in ("LOOKUP", "REMOVE", "SECINFO"):
        return {"name": x.string()}
    if name == "PUTFH":
        return {"at": x.opaque(_HANDLE)}
    if name == "OPEN":
        return _open4(x)
    if name == "CREATE":
        kind = x.u32()
        out: dict[str, Any] = {"kind": kind}
        if kind == 5:
            out["target"] = x.string()
        elif kind in (3, 4):
            x.skip(8)
        out["name"], out["set"] = x.string(), _attributes4(x)
        return out
    if name == "RENAME":
        return {"name": x.string(), "new": x.string()}
    if name == "LINK":
        return {"new": x.string()}
    if name == "SETATTR":
        x.skip(_STATE)
        return {"set": _attributes4(x)}
    if name == "READ":
        x.skip(_STATE + 8)
        return {"size": x.u32()}
    if name == "WRITE":
        x.skip(_STATE + 8 + 4)
        size = int.from_bytes(x.data[x.at : x.at + 4], "big")
        try:
            x.opaque()
        except IndexError:
            x.at = len(x.data)  # the capture cut the content
        return {"size": size}
    if name == "GETATTR":
        x.bitmap()
    elif name == "READDIR":
        x.skip(8 + 8 + 4 + 4)
        x.bitmap()
    elif name == "SETCLIENTID":
        x.skip(8)
        x.opaque()
        x.skip(4)
        x.string()
        x.string()
        x.skip(4)
    elif name in ("GETFH", "LOOKUPP", "PUTPUBFH", "PUTROOTFH", "READLINK", "RESTOREFH", "SAVEFH"):
        pass
    else:
        x.skip({"ACCESS": 4, "CLOSE": 4 + _STATE, "COMMIT": 12, "RENEW": 8, "SETCLIENTID_CONFIRM": 16, "DESTROY_SESSION": 16, "SECINFO_NO_NAME": 4,
                "SEQUENCE": 16 + 16, "DESTROY_CLIENTID": 8, "RECLAIM_COMPLETE": 4}[name])
    return {}


def _result4(name: str, x: Xdr) -> dict[str, Any]:
    if name == "GETFH":
        return {"handle": x.opaque(_HANDLE)}
    if name == "GETATTR":
        return {"is": _attributes4(x)}
    if name == "READ":
        x.skip(4)
        size = int.from_bytes(x.data[x.at : x.at + 4], "big")
        try:
            x.opaque()
        except IndexError:
            x.at = len(x.data)
        return {"size": size}
    if name == "WRITE":
        size = x.u32()
        x.skip(12)
        return {"size": size}
    if name == "CREATE":
        x.skip(_CHANGE)
        x.bitmap()
    elif name == "OPEN":
        x.skip(_STATE + _CHANGE + 4)
        x.bitmap()
        given = x.u32()
        if given in (1, 2):
            x.skip(_STATE + 4)
            if given == 2:
                x.skip(4 + 8)
            x.skip(12)
            x.string()
        elif given == 3 and x.u32() in (1, 2):
            x.skip(4)
    elif name in ("LOOKUP", "LOOKUPP", "PUTFH", "PUTPUBFH", "PUTROOTFH", "RESTOREFH", "SAVEFH", "RENEW", "SETCLIENTID_CONFIRM", "DESTROY_SESSION",
                  "DESTROY_CLIENTID", "RECLAIM_COMPLETE"):
        pass
    else:
        x.skip({"ACCESS": 8, "CLOSE": _STATE, "COMMIT": 8, "LINK": _CHANGE, "REMOVE": _CHANGE, "RENAME": 2 * _CHANGE, "SEQUENCE": 36,
                "SETCLIENTID": 16}[name])
    return {}


def arguments4(x: Xdr) -> list[tuple[str, dict[str, Any]]]:
    """The operations of a COMPOUND call, up to the first one that is not read here."""
    out: list[tuple[str, dict[str, Any]]] = []
    try:
        x.string()
        x.u32()
        for _ in range(min(x.u32(), 256)):
            name = _OPERATIONS[x.u32()]
            out.append((name, _argument4(name, x)))
    except (IndexError, KeyError, ValueError):
        pass
    return out


def result4(x: Xdr) -> tuple[int, list[tuple[str, int, dict[str, Any]]]]:
    """(status, what came of each operation): the first that fails is the last one tried."""
    out: list[tuple[str, int, dict[str, Any]]] = []
    status = 0
    try:
        status = x.u32()
        x.string()
        for _ in range(min(x.u32(), 256)):
            name, state = _OPERATIONS[x.u32()], x.u32()
            if name == "SETATTR":
                x.bitmap()  # what was set, also of one that failed
                out.append((name, state, {}))
            else:
                out.append((name, state, {} if state else _result4(name, x)))
    except (IndexError, KeyError, ValueError):
        pass
    return status, out
