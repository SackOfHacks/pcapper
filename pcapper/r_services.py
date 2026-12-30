"""rexec, rlogin and rsh, the remote shells of old Unix systems and of the
controls built on them (RFC 1282 and the BSD manuals): who runs what as whom.

Everything is in clear. rsh and rlogin ask for no password where the server
trusts the client's address and the name that the client gives, and anybody on
the network can take both. Behind its first line rlogin is a dialog like
Telnet's without the options; ``--telnet`` tells of all of them."""

from __future__ import annotations

import re
from typing import List, Optional, Sequence, Tuple

from .talks import End, Origin, finding
from .telnet import TelnetCommand, TelnetLogin, _Dialog, _is_text
from .utils import is_outside, plural, some, text_of

SERVICES = {512: "rexec", 513: "rlogin", 514: "rsh"}
_ORDER = re.compile(rb"\d{0,5}\0([^\0]{1,255})\0([^\0]{0,255})\0([^\0]*)\0")  # rsh: who asks, as whom, what; rexec: account, password, what
_ENTRY = re.compile(rb"\0([^\0]{0,255})\0([^\0]{1,255})\0([^\0]{0,64})\0")  # who asks, as whom, terminal and speed
_RESIZED = re.compile(rb"\xff\xffss.{8}", re.DOTALL)  # the client's window, between the keys
_MOST = 1 << 17  # of what stands in front of the dialog, the command included


class RemoteShell(_Dialog):
    """A connection to one of the three."""

    def __init__(self, client: End, server: End) -> None:
        super().__init__(client, server)
        self.asker = ""  # the account on the client, by its own word
        self.taken: Optional[bool] = None  # what the server says to it
        self.refusal = ""
        self._head = {True: b"", False: b""}
        self._past_head = {True: False, False: False}

    @property
    def service(self) -> str:  # type: ignore[override]
        return SERVICES.get(self.server_port, "")

    @property
    def is_telnet(self) -> bool:
        if self.account or self.service != "rlogin" or self.dialler is not None:
            return bool(self.account)
        return all(len(said) > 1 and _is_text(said) for said in self.openings.values())  # a dialog that began before the capture

    @property
    def trusted(self) -> bool:
        """Let in without a password."""
        return self.logon()[1] == "accepted" and not any(login.secret for login in self.logins)

    def logon(self) -> Tuple[str, str]:
        if not self.account:
            return "", "none"
        if self.service != "rlogin":
            return self.account, {True: "accepted", False: "refused", None: "no answer"}[self.taken]
        if self.logins:
            accepted = [login.accepted for login in self.logins]
            return self.account, "accepted" if True in accepted else "refused" if False in accepted else "no answer"
        return self.account, "refused" if self.taken is False or self.turned_away else "accepted" if self.let_in or self.commands else "no answer"

    def says(self, end: End, data: bytes, origin: Origin) -> None:
        by_client = self.by_client(end)
        if not self._past_head[by_client]:
            self._head[by_client] += data
            data = self._enter(origin, b"\0" in data) if by_client else self._answer()
        if self.service == "rlogin" and data:
            if by_client:
                self._typed(_RESIZED.sub(b"", data).decode("latin-1"), origin)
            else:
                self._heard(data.decode("latin-1"))

    def _enter(self, origin: Origin, may_end: bool) -> bytes:
        """What the client says first; the rest of it belongs to the dialog.
        Without a zero byte in what has just come it can't be complete."""
        head = self._head[True]
        if self.service == "rlogin" and head[:1] != b"\0":  # in the middle of the dialog
            self._past_head[True] = True
            return head
        found = (_ENTRY if self.service == "rlogin" else _ORDER).match(head) if may_end else None
        if found is None:
            self._past_head[True] = len(head) > _MOST
            return b""
        self._past_head[True] = True
        first, second, third = (text_of(part) for part in found.groups())
        if self.service == "rexec":
            self.account = first
            self.logins.append(TelnetLogin(*origin, self.client, self.client_port, self.server, self.server_port, first, second, self.taken, "rexec"))
        else:
            self.asker, self.account = first, second
        if self.service == "rlogin":
            self.terminal = third.partition("/")[0][:40]
        elif third.strip():
            self.commands.append(TelnetCommand(*origin, self.client, self.server, self.account, third))
            self.whole.add(origin[0])
        return head[found.end() :]

    def _answer(self) -> bytes:
        """A zero byte, or a one and the reason."""
        head = self._head[False]
        self._past_head[False] = True
        self.taken = {0: True, 1: False}.get(head[0])
        if self.taken is False:
            self.refusal = text_of(head[1:]).strip().split("\n")[0][:120]
        for login in self.logins:
            login.accepted = self.taken
        return head[1:] if self.taken is not None else head

    def over(self) -> None:
        super().over()
        for login in self.logins:  # a password alone was asked for
            login.account = login.account or self.account


def trust_findings(shells: Sequence[RemoteShell]) -> List[dict]:
    """Who was let in without a password, and who tried."""
    groups: dict[tuple[str, str, str, bool], List[RemoteShell]] = {}
    for shell in shells:
        logon = shell.logon()[1]
        if shell.trusted or logon == "refused" and not shell.logins:
            groups.setdefault((shell.client, shell.server, shell.service, logon == "refused"), []).append(shell)
    found = []
    for (client, server, service, refused), group in groups.items():
        whom = some(list(dict.fromkeys(f"{shell.asker or 'somebody'} as {shell.account}" for shell in group)), 3)
        what = some(list(dict.fromkeys(row.command[:80] for shell in group for row in shell.commands)), 3)
        grave = any(shell.account == "root" for shell in group) or is_outside(client, server)
        title = (f"{service} without a password refused" if refused else
                 f"Commands run over {service} without a password" if service == "rsh" else f"Logon over {service} without a password")
        found.append(finding(
            "low" if refused else "high" if grave else "warning", title, group,
            whom + (f": {what}" if what else "") + (f"; {group[0].refusal}" if refused and group[0].refusal else "")
            + ("" if refused else "; the server trusts the client's address, which anybody on the network can take")
            + (f" ({plural(len(group), 'connection')})" if len(group) > 1 else ""), "T1021"))
    return found
