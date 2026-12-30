"""What a file is: by its first bytes, by its name, and by the type that a
server or a mail declares for it. Where the three disagree in a way that
hides something, :func:`disguise` says so. One table for every report."""

from __future__ import annotations

import base64
import io
import re
import zipfile
from pathlib import PurePosixPath
from typing import Optional

# A Windows program that a repeating XOR key or Base64 keeps from being seen as
# one: how exploit kits and droppers send theirs.
_XORED, _BASE64 = "EXE/DLL (XOR)", "EXE/DLL (Base64)"
# What detect_file_type_bytes calls a program, and a script.
EXECUTABLE_FILE_TYPES = frozenset({"EXE/DLL", "ELF", "MACHO", "MSI", _XORED, _BASE64})
SCRIPT_FILE_TYPES = frozenset({
    "PowerShell script", "VBScript", "JScript", "Batch file", "Script component", "Shell script", "Python script", "Perl script",
})
# No signature: their bytes contradict no name.
NO_SIGNATURE = frozenset({"", "TEXT", "BINARY", "UNKNOWN"})

_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF", "PDF"),
    (b"PK\x03\x04", "ZIP/Office"),
    (b"PK\x05\x06", "ZIP/Office"),  # an empty one
    (b"\x7fELF", "ELF"),
    (b"\x89PNG", "PNG"),
    (b"\xff\xd8\xff", "JPG"),
    (b"GIF8", "GIF"),
    (b"\x1f\x8b", "GZIP"),
    (b"\xfd7zXZ\x00", "XZ"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7Z"),
    (b"MSCF\x00\x00\x00\x00", "CAB"),
    (b"\xcf\xfa\xed\xfe", "MACHO"),
    (b"\xce\xfa\xed\xfe", "MACHO"),
    (b"\xfe\xed\xfa\xcf", "MACHO"),
    (b"\xfe\xed\xfa\xce", "MACHO"),
    # A shortcut with the class id of one behind its header size.
    (b"L\x00\x00\x00\x01\x14\x02\x00", "LNK"),
    # What an intruder carries off: password databases, memory, logs.
    (b"regf", "Registry hive"),
    (b"MDMP\x93\xa7", "Memory dump"),
    (b"ElfFile\x00", "Event log"),
    (b"SQLite format 3\x00", "SQLite"),
    (b"\xd4\xc3\xb2\xa1", "PCAP"),
    (b"\xa1\xb2\xc3\xd4", "PCAP"),
    (b"\x4d\x3c\xb2\xa1", "PCAP"),
    (b"Cr24", "Browser extension"),
)
_OLE2 = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MSI_CLASS = bytes.fromhex("84100c0000000000c000000000000046")


def detect_file_type_bytes(data: bytes) -> str:
    """The type that the first bytes of a file show."""
    if data.startswith(b"MZ") and not is_text(data[:64]):
        return "EXE/DLL"
    for magic, name in _SIGNATURES:
        if data.startswith(magic):
            return name
    if data.startswith(_OLE2):
        # A compound file: Office before 2007, and Windows installers, which
        # the class of its root says.
        shift, first = int.from_bytes(data[30:32], "little"), int.from_bytes(data[48:52], "little")
        root = (first + 1) << shift if shift in (9, 12) else 0
        return "MSI" if data[root + 80 : root + 96] == _MSI_CLASS else "OLE2/Office"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        # A universal macOS binary counts its architectures here, a Java class
        # file has its version, 45 or more.
        return "MACHO" if int.from_bytes(data[4:8], "big") < 45 else "Java class"
    if data[:3] in (b"FWS", b"CWS", b"ZWS") and len(data) >= 8 and 0 < data[3] < 64:
        return "Flash"
    if data[4:8] == b"\xef\xcd\xab\x89":
        return "ESE database"  # ntds.dit among them
    if data[:4] == b"\n\r\r\n" and data[8:12] in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
        return "PCAP"  # pcapng
    if data[128:134] == b"DICM\x02\0":
        return "DICOM"
    if data.startswith(b"BZh") and data[4:10] in (b"1AY&SY", b"\x17rE8P\x90"):
        return "BZ2"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "WEBP"
    if data.startswith(b"BM") and data[6:10] == b"\x00\x00\x00\x00" and len(data) >= 26:
        return "BMP"
    if data[:4] == b"\x00\x00\x01\x00" and len(data) >= 22 and data[4] and not data[5] and data[9] == 0:
        return "ICO"
    if data[257:262] == b"ustar":
        return "TAR"
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n")[:16].lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
        return "HTML"
    if head.startswith(b"{\\rtf"):
        return "RTF"
    if is_text(data[:4096]):
        return _BASE64 if _from_base64(data[:8192]) else script_type(data) or "TEXT"
    return _XORED if _xor_key(data[:4096]) else "BINARY"


# A script has no signature; what only its language says tells it from other
# text. A page's own JavaScript is no script in this sense: it asks for
# nothing outside of the browser.
_CMDLET_RE = re.compile(
    r"\b(?:(?:Get|Set|Add|Clear)-(?:Content|Item(?:Property)?|Location|Variable|ExecutionPolicy|MpPreference|Date|Process|Service"
    r"|ChildItem|WmiObject|CimInstance|EventLog|WinEvent|Random|Member|Command|Host|Acl|ComputerInfo|NetAdapter|HotFix|Clipboard"
    r"|LocalUser|ADUser|ADComputer|ADGroup\w*|Credential|Culture)|(?:New|Remove|Copy|Move|Rename|Test|Join|Split|Resolve)-(?:Object"
    r"|Item(?:Property)?|Path|Service|LocalUser|PSSession|PSDrive|Connection|NetConnection|ModuleManifest)|Invoke-(?:Expression"
    r"|WebRequest|RestMethod|Command|WmiMethod|CimMethod|Item)|(?:Start|Stop|Wait)-(?:Process|Sleep|Job|Service|BitsTransfer"
    r"|Transcript)|(?:Write|Out)-(?:Host|Output|Error|Warning|Verbose|Null|String|File)|(?:Where|ForEach|Select|Sort|Group|Measure)-"
    r"(?:Object|String)|Convert(?:To|From)-(?:Json|SecureString|Csv|StringData)|(?:Compress|Expand)-Archive|(?:Import|Export)-"
    r"(?:Module\w*|Csv|Clixml)|Add-Type|(?:New|Register|Set)-ScheduledTask\w*)\b", re.IGNORECASE)
_PS_SYNTAX_RE = re.compile(  # [Type]::Member, which CSS has too, with other names behind it
    r"\[[a-z][\w.]{2,80}(?:\[\])?\]::(?!before|after|selection|placeholder|first-|marker|backdrop)\w+|\[(?:CmdletBinding|Parameter)\(",
    re.IGNORECASE)
_PS_VARIABLE_RE = re.compile(r"(?:^|[;{(\s])\$(?:(?:global|script|env):)?(?:\w+|\{[^}\r\n]{1,300}\})\s*[-+]?=(?!=)", re.MULTILINE)
_PS_START_RE = re.compile(  # not prose about PowerShell, which begins with words
    r"\s*(?:<#|#|\$|\(|\[|(?:iex|iwr|irm)\b|(?:function|using)\s|(?:param|if|while|foreach)\s*\(|try\s*\{|&\s*[({'\"$]|[a-z]+-[a-z]+\b)",
    re.IGNORECASE)
_VBS_RE = re.compile(  # from the start of the line itself, not from every empty line above it
    r"(?:^|:)[^\S\n]*Set\s+\w+\s*=\s*(?:\w+\.)?CreateObject\s*\(|^[^\S\n]*On\s+Error\s+Resume\s+Next\b", re.IGNORECASE | re.MULTILINE)
_JAVASCRIPT_RE = re.compile(r"\bfunction\b[^\r\n]{0,80}\{|\bvar\s+\w+\s*[=;,]|\bdocument\.")
_SCRIPT_HOST_RE = re.compile(
    r"\bWScript\.(?:Shell|CreateObject|Sleep|Quit|ScriptFullName|Arguments|Echo)\b"
    r"|\bnew\s+ActiveXObject\s*\(\s*['\"](?:WScript|Scripting|Shell|ADODB)\.", re.IGNORECASE)
_COMPONENT_RE = re.compile(
    r"\s*(?:<\?xml[^>]{0,200}\?>\s*)?<(?:component|scriptlet|package|job)\b.*?<script\b", re.IGNORECASE | re.DOTALL)
_BATCH_RE = re.compile(r"\s*(?:@echo\s+(?:off|on)\b|@?setlocal\b|@?(?:cmd|powershell|start)(?:\.exe)?\s+[/-]\w)", re.IGNORECASE)
_INTERPRETER_RE = re.compile(r"#!\s{0,20}/\S{0,200}?(?:/env\s{1,20}(?:-S\s{1,20})?)?(\w{1,40})(?:[\s.\d]|$)")


def script_type(data: bytes) -> str:
    """The kind of script that a text is, by its code; "" for other text."""
    head = data[:65536]
    text = head.decode("utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "latin-1", errors="replace").removeprefix("\xef\xbb\xbf")
    if text.startswith("#!"):
        interpreter = _INTERPRETER_RE.match(text)
        name = interpreter.group(1).lower() if interpreter else ""
        return "Shell script" if name.endswith("sh") else {"python": "Python script", "perl": "Perl script"}.get(name.rstrip("23"), "")
    if _COMPONENT_RE.match(text):
        return "Script component"
    if _BATCH_RE.match(text):
        return "Batch file"
    if _PS_START_RE.match(text) and "```" not in text:
        names = len({name.lower() for name in _CMDLET_RE.findall(text)})
        syntax = bool(_PS_SYNTAX_RE.search(text)) + bool(_PS_VARIABLE_RE.search(text))
        start = text.lstrip()[:4].lower()
        # Behind a "#" is a comment, or the title of a text about PowerShell.
        if start in ("iex ", "iex(") or names and syntax or names + syntax >= 2 and not start.startswith("#"):
            return "PowerShell script"
    plain = text.lower()  # the patterns take longer than a look for a word that they need
    if ("createobject" in plain or "resume" in plain) and _VBS_RE.search(text) and not _JAVASCRIPT_RE.search(text):
        return "VBScript"
    return "JScript" if ("wscript" in plain or "activexobject" in plain) and _SCRIPT_HOST_RE.search(text) else ""


def _is_windows_program(data: bytes) -> bool:
    """An MZ header that leads to a PE one."""
    at = int.from_bytes(data[60:64], "little")
    return data[:2] == b"MZ" and at >= 4 and data[at : at + 4] == b"PE\0\0"


def _xor(data: bytes, key: bytes) -> bytes:
    pad = (key * (len(data) // len(key) + 1))[: len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(data), "big")


def _xor_key(head: bytes) -> bytes:
    """The repeating key, of up to 32 bytes, that hides a Windows program;
    b"" for anything else. Bytes 28 to 59 of a program's header are zero, so
    that the key itself stands there."""
    zeros = head[28:60]
    if len(zeros) < 32:
        return b""
    length = next((n for n in range(1, 32) if zeros[n:] == zeros[:-n]), 32)
    key = bytes(zeros[(at - 28) % length] for at in range(length))
    return key if any(key) and _is_windows_program(_xor(head, key)) else b""


# With or without the header that certutil -encode writes.
_BASE64_PROGRAM_RE = re.compile(rb"\s*(?:-----BEGIN [A-Z ]{1,40}-----\s*)?(TV[opqr][A-Za-z0-9+/\s]{84,})")


def _from_base64(data: bytes) -> bytes:
    """The Windows program that the text ``data`` is, or b""."""
    found = _BASE64_PROGRAM_RE.match(data)
    if not found:
        return b""
    text = b"".join(found.group(1).split())
    program = base64.b64decode(text[: len(text) // 4 * 4])
    return program if _is_windows_program(program) else b""


def decode_program(data: bytes) -> Optional[tuple[str, bytes]]:
    """How an encoded Windows program is encoded, such as "XOR key 0x29", and
    the program; None when ``data`` is not one."""
    if key := _xor_key(data[:4096]):
        text = len(key) > 1 and all(33 <= byte < 127 and byte != 0x22 for byte in key)
        return "XOR key " + (f'"{key.decode("ascii")}"' if text else f"0x{key.hex()}"), _xor(data, key)
    program = _from_base64(data)
    return ("Base64", program) if program else None


def is_text(data: bytes) -> bool:
    """Printable characters: ASCII, UTF-8, UTF-16 with its mark, or a code
    page (an accent here and there among ASCII)."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = data[: len(data) // 2 * 2].decode("utf-16")
        except UnicodeDecodeError:
            return False
        return _printable(text.lstrip("\ufeff"))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start >= len(data) - 3:
            return _printable(data[: exc.start].decode("utf-8"))  # a character cut at the end
        high = len(data.translate(None, _ASCII))
        return high * 10 <= len(data) * 3 and not data.translate(None, _IN_CODE_PAGES)
    return _printable(text.lstrip("\ufeff"))


_ASCII = bytes(range(0x80))
_IN_CODE_PAGES = bytes([*b"\t\r\n\f", *range(32, 127), *range(0x82, 0x9D), *range(0xA0, 0x100)])


def _printable(text: str) -> bool:
    return bool(text) and text.replace("\n", "").replace("\r", "").replace("\t", "").replace("\f", "").isprintable()


# The extensions each type goes by.
_TYPE_EXTENSIONS: dict[str, str] = {
    "EXE/DLL": ".exe .dll .sys .scr .cpl .ocx .com .pif .drv .efi .ax .acm .tsp .mui .tlb .rll .node .pyd .xll .bin",
    "ELF": ".elf .so .o .ko .out .axf .prx .bin",
    "MACHO": ".dylib .bundle .so .o .out .bin",
    "Java class": ".class",
    "MSI": ".msi .msp .msm",
    "LNK": ".lnk",
    "PDF": ".pdf .ai",
    "RTF": ".rtf .doc .dot",
    "OLE2/Office": ".doc .dot .xls .xlt .xla .ppt .pps .pot .msg .vsd .mpp .pub .db .wps .hwp",
    "ZIP/Office": ".zip .docx .docm .dotx .dotm .xlsx .xlsm .xltx .xltm .xlsb .xlam .pptx .pptm .ppsx .ppsm .potx .potm"
                  " .vsdx .vsdm .odt .ods .odp .odg .epub .xps .oxps .jar .war .ear .apk .aab .ipa .xap .xpi .nupkg"
                  " .vsix .msix .appx .msixbundle .appxbundle .whl .egg .kmz .cbz .3mf .gadget",
    "RAR": ".rar .cbr",
    "7Z": ".7z",
    "CAB": ".cab .msu .dl_ .ex_ .sy_",
    "GZIP": ".gz .tgz .gzip .svgz .emz .wmz",
    "BZ2": ".bz2 .tbz .tbz2",
    "XZ": ".xz .txz",
    "TAR": ".tar .ova",
    "PNG": ".png", "JPG": ".jpg .jpeg .jpe .jfif", "GIF": ".gif", "BMP": ".bmp .dib", "ICO": ".ico .cur",
    "WEBP": ".webp",
    "Flash": ".swf",
    "HTML": ".html .htm .xhtml .shtml .hta",
    "X509": ".cer .crt .pem .der .p7b .pfx .p12",
    "DICOM": ".dcm",
    "PCAP": ".pcap .pcapng .cap .dmp",
    "Browser extension": ".crx",
    "SQLite": ".sqlite .sqlite3 .db",
    "Event log": ".evtx",
    "Memory dump": ".dmp .mdmp",
    "ESE database": ".dit .edb .sdb",
    "PowerShell script": ".ps1 .psm1 .psd1",
    "VBScript": ".vbs .bas .asp",
    "JScript": ".js .jse",
    "Batch file": ".bat .cmd",
    "Script component": ".sct .wsc .wsf .xml .hta",
    "Shell script": ".sh .bash .run .cgi",
    "Python script": ".py .cgi",
    "Perl script": ".pl .pm .cgi",
}
_BY_TYPE = {name: tuple(text.split()) for name, text in _TYPE_EXTENSIONS.items()}

# What a name says by its extension. Types of one kind stand in for each other
# all the time (a PNG called .jpg, a new Word file called .doc); one kind under
# the name of another does not come about by itself.
_KINDS = {
    "program": ("EXE/DLL", "ELF", "MACHO", "Java class", "MSI", "LNK"),
    "document": ("PDF", "RTF", "OLE2/Office"),
    "archive": ("ZIP/Office", "RAR", "7Z", "CAB", "GZIP", "BZ2", "XZ", "TAR", "Browser extension"),
    "image": ("PNG", "JPG", "GIF", "BMP", "ICO", "WEBP"),
    "Flash file": ("Flash",),
    "script": ("PowerShell script", "VBScript", "JScript", "Batch file"),
}
_KIND_OF_TYPE = {name: kind for kind, names in _KINDS.items() for name in names}
_OFFICE = (".docx .docm .dotx .dotm .xlsx .xlsm .xltx .xltm .xlsb .xlam .pptx .pptm .ppsx .ppsm .potx .potm .vsdx"
           " .vsdm .odt .ods .odp .odg .epub .xps .oxps").split()
_KIND_OF_EXTENSION = {ext: kind for name, kind in _KIND_OF_TYPE.items() for ext in _BY_TYPE[name]}
_KIND_OF_EXTENSION.update(dict.fromkeys(_OFFICE, "document"))
_KIND_OF_EXTENSION.update(dict.fromkeys(".txt .log .csv .ini .cfg .conf .xml .json .md .css .js .eml".split(), "text"))
_KIND_OF_EXTENSION.update(dict.fromkeys(".tif .tiff .svg .psd .heic".split(), "image"))
_KIND_OF_EXTENSION.update(dict.fromkeys(
    ".mp3 .mp4 .m4a .m4v .avi .mov .wmv .wma .wav .flac .ogg .webm .mkv .mpg .mpeg .flv .ttf .otf .woff .woff2".split(),
    "media file"))
del _KIND_OF_EXTENSION[".bin"]  # says nothing

_KIND_OF_CONTENT_TYPE = (
    ("image/", "image"), ("audio/", "media file"), ("video/", "media file"), ("font/", "media file"),
    ("application/pdf", "document"), ("application/msword", "document"), ("application/vnd.ms-", "document"),
    ("application/vnd.openxmlformats", "document"), ("application/json", "text"), ("text/", "text"),
)


def extensions_of(file_type: str) -> tuple[str, ...]:
    """The extensions ``file_type`` goes by, the usual one first."""
    return _BY_TYPE.get(file_type, ())


def extension(name: str) -> str:
    return PurePosixPath(str(name or "").replace("\\", "/")).suffix.lower()


def disguise(name: str, file_type: str, content_type: str = "") -> Optional[str]:
    """How a file passes for another kind than its bytes show: "a .jpg name"
    or "an image/png label"; None when it does not. A page's address (.php,
    .aspx) names the program that made the answer, not the file."""
    kind = _KIND_OF_TYPE.get(file_type)
    ext = extension(name)
    claimed = _KIND_OF_EXTENSION.get(ext)
    if kind is None or claimed in ("program", "script") or ext in extensions_of(file_type):
        return None  # nothing hidden from who sees a program's name
    if claimed and claimed != kind and not _alike(kind, claimed, file_type, ext):
        return f"a {ext} name"
    if kind != "program":
        return None  # servers label the rest carelessly
    label = str(content_type or "").split(";", 1)[0].strip().lower()
    if any(label.startswith(prefix) for prefix, _kind in _KIND_OF_CONTENT_TYPE):
        return f"the label {label}"
    return None


def _alike(kind: str, claimed: str, file_type: str, ext: str) -> bool:
    if {kind, claimed} == {"document", "archive"}:
        return "PDF" not in (file_type, ext[1:].upper())  # Office files are ZIP archives; a protected one is a compound file
    if kind == "image" and claimed == "text":
        return True  # the counting pixel behind a script's address
    return file_type == "GZIP" and claimed in ("text", "image", "media file")  # compressed by the web server


_CONTENT_TYPE_EXTENSIONS = {
    "text/plain": "txt",
    "text/html": "html",
    "text/css": "css",
    "text/csv": "csv",
    "text/rtf": "rtf",
    "text/xml": "xml",
    "text/javascript": "js",
    "application/javascript": "js",
    "application/x-javascript": "js",
    "application/json": "json",
    "application/xml": "xml",
    "application/pdf": "pdf",
    "application/rtf": "rtf",
    "application/x-rtf": "rtf",
    "application/zip": "zip",
    "application/x-zip-compressed": "zip",
    "application/gzip": "gz",
    "application/x-gzip": "gz",
    "application/x-7z-compressed": "7z",
    "application/x-rar-compressed": "rar",
    "application/vnd.rar": "rar",
    "application/vnd.ms-cab-compressed": "cab",
    "application/java-archive": "jar",
    "application/x-java-archive": "jar",
    "application/x-silverlight-app": "xap",
    "application/x-shockwave-flash": "swf",
    "application/x-msdownload": "exe",
    "application/x-dosexec": "exe",
    "application/x-msdos-program": "exe",
    "application/vnd.microsoft.portable-executable": "exe",
    "application/x-msi": "msi",
    "application/vnd.android.package-archive": "apk",
    "application/hta": "hta",
    "application/ocsp-response": "ocsp",
    "application/pkix-cert": "cer",
    "application/pkix-crl": "crl",
    "application/octet-stream": "bin",
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/gif": "gif",
    "image/bmp": "bmp",
    "image/tiff": "tiff",
    "image/webp": "webp",
    "image/svg+xml": "svg",
    "image/x-icon": "ico",
    "image/vnd.microsoft.icon": "ico",
    "application/msword": "doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.ms-excel": "xls",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/vnd.ms-powerpoint": "ppt",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
}


def extension_for(content_type: str) -> Optional[str]:
    """The extension, without its dot, that a content type stands for."""
    return _CONTENT_TYPE_EXTENSIONS.get(str(content_type or "").split(";", 1)[0].strip().lower())


# What Windows starts on a double click, by its name.
PROGRAM_NAMES = frozenset(".exe .scr .pif .com .cpl .dll .msi".split())
SCRIPT_NAMES = frozenset(".js .jse .vbs .vbe .wsf .wsh .hta .scr .pif .lnk .ps1 .bat .cmd .jar .cpl".split())
# Archives that are programs of a kind, or parts of some, as their names say.
_PACKAGES = frozenset(".jar .war .ear .aar .apk .xpi .crx .nupkg .whl .egg .vsix .msix .appx .msixbundle .appxbundle .ipa".split())
_VBA = "_VBA_PROJECT".encode("utf-16-le")  # the storage of an Office document's macros
# What stands before each file that was put into a OneNote section (MS-ONESTORE
# 2.6.13: the object's number, a size, 12 bytes, the file).
_ONENOTE_FILE = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
_MOST_NOTED = 1_000  # files in one note that are looked at


def what_runs(content: bytes, kind: str, name: str = "") -> str:
    """What a file holds that can run: a macro, a script put into a note, or in
    an archive a program or a script, by its name there."""
    if kind == "OLE2/Office" and _VBA in content:
        return "a macro"
    if kind == "OneNote":
        at = content.find(_ONENOTE_FILE)
        for _ in range(_MOST_NOTED):
            if at < 0:
                break
            size = int.from_bytes(content[at + 16 : at + 24], "little")
            inner = detect_file_type_bytes(content[at + 36 : at + 36 + min(size, 1 << 16)])
            if inner in EXECUTABLE_FILE_TYPES | SCRIPT_FILE_TYPES | {"LNK"}:
                return f"a {inner}"
            at = content.find(_ONENOTE_FILE, at + 16)
        return ""
    if not content.startswith(b"PK\x03\x04"):
        return ""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            return _runs_in(archive, name)
    except Exception:  # noqa: BLE001 - a damaged or hostile archive raises whatever its module does
        return ""


IN_TRUTH, AMONG = "(a program in truth)", " among "
_FEW_FILES = 5  # that are sent to somebody to open one of them; software has more
_LOOKED_INTO = 50  # files of an archive whose first bytes are read


def _runs_in(archive: zipfile.ZipFile, name: str) -> str:
    members = [entry for entry in archive.infolist()[:2000] if not entry.is_dir()]
    if any(entry.filename.lower().endswith("vbaproject.bin") for entry in members):
        return "a macro"
    if extension(name) in _PACKAGES:
        return ""
    armed = next((entry for kinds in (PROGRAM_NAMES, SCRIPT_NAMES) for entry in members if extension(entry.filename) in kinds), None)
    if armed is not None:
        among = f"{AMONG}{len(members):,} files" if len(members) > _FEW_FILES else ""
        return armed.filename.rsplit("/", 1)[-1][-80:] + (" (behind a password)" if armed.flag_bits & 1 else "") + among
    for entry in members[:_LOOKED_INTO]:
        if not entry.flag_bits & 1:
            with archive.open(entry) as member:
                if detect_file_type_bytes(member.read(64)) == "EXE/DLL":
                    return f"{entry.filename.rsplit('/', 1)[-1][-80:]} {IN_TRUTH}"
    return ""


def program_flaw(data: bytes) -> str:
    """Why Windows will not run a whole file that begins like a program of its
    own, "" when nothing speaks against it."""
    if data[:2] != b"MZ":
        return ""
    at = int.from_bytes(data[60:64], "little")
    if data[at : at + 4] != b"PE\0\0":
        return "" if data[at : at + 2] in (b"NE", b"LE", b"LX") else "without the header that Windows needs to run it"
    first = at + 24 + int.from_bytes(data[at + 20 : at + 22], "little")
    unit = min(max(int.from_bytes(data[at + 60 : at + 64], "little"), 512), 4096)  # sizes are rounded up to this
    for section in range(first, first + 40 * int.from_bytes(data[at + 6 : at + 8], "little"), 40):
        size, begin = (int.from_bytes(data[section + k : section + k + 4], "little") for k in (16, 20))
        if size and begin and begin + size - len(data) >= unit:
            return "damaged: its header names a part that it doesn't have"
    return ""
