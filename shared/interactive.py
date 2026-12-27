"""
Commands that take time or read the keyboard: downloads, ping, sleep, password
prompts and editors.

Instant answers are what gave these away. A download has to look up a name, open
a connection and count upwards; sudo has to wait for a password. When there is no
terminal (output piped or redirected, or a background job) they return their
final text instead. Nothing here opens a real connection.
"""

import datetime
import hashlib
import random
import re
from urllib.parse import urlsplit

from . import command_engine as engine
from . import editors
from . import shell
from .terminal import Interrupted, KeyParser

# A browser terminal can't send Ctrl+C, so nothing may hold it for long.
_LONGEST_UNATTENDED_WAIT = 10


def _pause(vfs, low, high=None):
    if vfs.tty:
        vfs.tty.sleep(random.uniform(low, high or low))


def _keys(vfs):
    """The session's key parser, or None if this terminal can't read keys."""
    if not (vfs.tty and vfs.tty.interactive):
        return None
    if not getattr(vfs.tty, "parser", None):
        vfs.tty.parser = KeyParser()
    return vfs.tty.parser


def _seed(text):
    return int(hashlib.sha256(text.encode()).hexdigest(), 16)


def fake_address(host):
    """A stable public-looking address, so the same name always resolves the same way."""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return host
    if host in ("localhost", engine.HOSTNAME):
        return "127.0.0.1"
    seed = _seed(host)
    first = (13, 18, 34, 35, 44, 52, 54, 104, 151, 185)[seed % 10]
    return f"{first}.{seed // 10 % 250 + 2}.{seed // 2500 % 250 + 2}.{seed // 625000 % 250 + 2}"


# ---------------------------------------------------------------------------
# sleep
# ---------------------------------------------------------------------------

def _sleep(args, stdin, vfs):
    if not args:
        return "", "sleep: missing operand\nTry 'sleep --help' for more information.\n", 1
    total = 0.0
    for arg in args:
        match = re.fullmatch(r"(\d+\.?\d*|\.\d+)([smhd]?)", arg)
        if not match:
            return "", (f"sleep: invalid time interval ‘{arg}’\n"
                        "Try 'sleep --help' for more information.\n"), 1
        total += float(match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]
    if vfs.tty:
        if not vfs.tty.interactive:
            total = min(total, _LONGEST_UNATTENDED_WAIT)
        vfs.tty.sleep(min(total, 86400))
    return "", "", 0


# ---------------------------------------------------------------------------
# Passwords. What gets typed here is worth more than most of the session.
# ---------------------------------------------------------------------------

def _note_password(vfs, tool, typed):
    vfs.intel.setdefault("passwords_typed", []).append(f"{tool}: {typed}")


def _sudo(args, stdin, vfs):
    if not args:
        return "", ("usage: sudo -h | -K | -k | -V\n"
                    "usage: sudo -v [-AknS] [-g group] [-h host] [-p prompt] [-u user]\n"
                    "usage: sudo -l [-AknS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command]\n"
                    "usage: sudo [-AbEHknPS] [-u user] [VAR=value] [-i|-s] [<command>]\n"), 1
    if args[0] in ("-V", "--version"):
        return ("Sudo version 1.9.9\nSudoers policy plugin version 1.9.9\n"
                "Sudoers file grammar version 48\nSudoers I/O plugin version 1.9.9\n"), "", 0
    if args[0] in ("-k", "-K"):
        return "", "", 0
    if args[0] in ("-l", "--list"):
        return f"Sorry, user {vfs.user} may not run sudo on {engine.HOSTNAME}.\n", "", 1
    vfs.intel["privilege_escalation"] = " ".join(["sudo"] + args)
    if args[0] == "-n":
        return "", "sudo: a password is required\n", 1

    prompt, parser = f"[sudo] password for {vfs.user}: ", _keys(vfs)
    if parser is None:
        _pause(vfs, 1.5, 2.2)
        return "", f"{prompt}\nsudo: 1 incorrect password attempt\n", 1
    for attempt in range(3):
        typed = vfs.tty.read_secret(prompt, parser)
        _note_password(vfs, "sudo", typed)
        if typed and typed == vfs.login_password:
            _pause(vfs, 0.1, 0.3)
            return "", f"{vfs.user} is not in the sudoers file.  This incident will be reported.\n", 1
        _pause(vfs, 1.6, 2.4)           # PAM waits after a wrong password
        if attempt < 2:
            vfs.tty.write("Sorry, try again.\n")
    return "", "sudo: 3 incorrect password attempts\n", 1


def _su(args, stdin, vfs):
    names = [a for a in args if not a.startswith("-")]
    target = names[0] if names else "root"
    vfs.intel["privilege_escalation"] = " ".join(["su"] + args)
    if target not in ("root", vfs.user) and f"\n{target}:" not in "\n" + engine.ETC_PASSWD:
        return "", f"su: user {target} does not exist or the user entry does not contain all the required fields\n", 1
    parser = _keys(vfs)
    if parser is None:
        _pause(vfs, 1.5, 2.2)
        return "", "Password: \nsu: Authentication failure\n", 1
    typed = vfs.tty.read_secret("Password: ", parser)
    _note_password(vfs, f"su {target}", typed)
    if target == vfs.user and typed == vfs.login_password:
        return "", "", 0
    _pause(vfs, 1.6, 2.6)
    return "", "su: Authentication failure\n", 1


def _passwd(args, stdin, vfs):
    names = [a for a in args if not a.startswith("-")]
    if names and names[0] != vfs.user:
        return "", f"passwd: You may not view or modify password information for {names[0]}.\n", 1
    parser = _keys(vfs)
    refused = "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
    if parser is None:
        _pause(vfs, 1.5, 2.2)
        return "", f"Changing password for {vfs.user}.\nCurrent password: \n{refused}", 10
    vfs.tty.write(f"Changing password for {vfs.user}.\n")
    typed = vfs.tty.read_secret("Current password: ", parser)
    _note_password(vfs, "passwd (current)", typed)
    if typed != vfs.login_password:
        _pause(vfs, 1.6, 2.4)
        return "", refused, 10
    new = vfs.tty.read_secret("New password: ", parser)
    again = vfs.tty.read_secret("Retype new password: ", parser)
    _note_password(vfs, "passwd (new)", new)
    if not new:
        return "", "No password has been supplied.\n" + refused, 10
    if new != again:
        return "", "Sorry, passwords do not match.\n" + refused, 10
    vfs.login_password = new
    return "", "passwd: password updated successfully\n", 0


# ---------------------------------------------------------------------------
# Downloads. The URL is the most valuable thing a honeypot captures.
# ---------------------------------------------------------------------------

_TEXT_TYPES = {".sh": "application/x-sh", ".py": "text/x-python", ".pl": "text/x-perl",
               ".txt": "text/plain", ".html": "text/html", ".php": "text/html",
               ".json": "application/json", ".conf": "text/plain", ".c": "text/x-csrc"}
_ARCHIVES = {".gz": "application/x-gzip", ".tgz": "application/x-gzip", ".zip": "application/zip",
             ".bz2": "application/x-bzip2", ".xz": "application/x-xz", ".deb": "application/x-debian-package"}


class Remote:
    """What we pretend is at the other end of a URL. Same URL, same answer."""

    def __init__(self, url):
        self.url = url if "://" in url else "http://" + url
        parts = urlsplit(self.url)
        self.host = parts.hostname or ""
        self.secure = parts.scheme == "https"
        self.port = parts.port or {"https": 443, "ftp": 21}.get(parts.scheme, 80)
        self.address = fake_address(self.host)
        self.is_name = self.address != self.host
        self.name = parts.path.rstrip("/").split("/")[-1] or "index.html"
        if parts.path.endswith("/"):
            self.name = "index.html"
        extension = "." + self.name.rsplit(".", 1)[-1].lower() if "." in self.name else ""
        seed = _seed(self.url)
        self.binary = extension not in _TEXT_TYPES
        self.kind = _TEXT_TYPES.get(extension) or _ARCHIVES.get(extension, "application/octet-stream")
        self.size = 900_000 + seed % 6_500_000 if self.binary else 1_400 + seed % 11_000
        self.speed = 700_000 + seed // 7 % 1_900_000        # bytes per second


def _remote(url):
    """A Remote, or None if the URL makes no sense."""
    try:
        remote = Remote(url)
    except ValueError:
        return None
    return remote if re.fullmatch(r"[A-Za-z0-9._-]+|[0-9a-fA-F:]+", remote.host) else None


def _parse(args, with_value, letters_with_value):
    """Split arguments into ({option: value}, [operands]), understanding -sSLo file."""
    options, operands, i = {}, [], 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("--") and len(arg) > 2:
            name, sign, value = arg.partition("=")
            if not sign and name in with_value and i + 1 < len(args):
                i += 1
                value = args[i]
            options[name] = value
        elif arg.startswith("-") and len(arg) > 1:
            for index, letter in enumerate(arg[1:], 2):
                if letter in letters_with_value:
                    value = arg[index:]
                    if not value and i + 1 < len(args):
                        i += 1
                        value = args[i]
                    options["-" + letter] = value
                    break
                options["-" + letter] = ""
        else:
            operands.append(arg)
        i += 1
    return options, operands


def _save(name, remote, vfs, tool):
    """Put the downloaded file in place. Returns an error line, or ""."""
    path = engine._resolve(name, vfs.cwd, vfs.home)
    if path == "/dev/null":
        return ""
    error = shell._write(name, "", False, vfs)
    if error:
        return error.replace("bash: ", "", 1)
    vfs.invented_files.pop(path, None)
    vfs.downloads[path] = {"url": remote.url, "size": remote.size, "binary": remote.binary}
    return ""


def _human(size):
    """wget's sizes: 2847 -> 2.8K."""
    for unit in ("", "K", "M"):
        if size < 1024 or unit == "M":
            return f"{size:.0f}" if not unit else f"{size:.1f}{unit}" if size < 100 else f"{size:.0f}{unit}"
        size /= 1024


def _bar_size(size):
    return f"{size / 1048576:.2f}M" if size >= 1048576 else f"{size / 1024:.2f}K" if size >= 1024 else str(size)


def _rate(speed):
    return f"{speed / 1048576:.2f}MB/s" if speed >= 1048576 else f"{speed / 1024:.0f}KB/s"


class _Progress:
    """Collects what the tool says on stderr, or shows it live if that's the terminal."""

    def __init__(self, vfs, quiet):
        self.vfs, self.quiet, self.text = vfs, quiet, ""
        self.live = bool(vfs.tty and vfs.stderr_live and not quiet)

    def say(self, text):
        if self.live:
            self.vfs.tty.write(text)
        elif not self.quiet:
            self.text += text

    def redraw(self, text):
        if self.live:
            self.vfs.tty.write("\r" + text, log=False)

    def wait(self, low, high=None):
        _pause(self.vfs, low, high)


def _transfer(remote, frame, progress, vfs):
    """Count a download upwards. Returns how long it took."""
    if not vfs.tty:
        return remote.size / remote.speed
    done, elapsed, speed = 0, 0.0, remote.speed
    while done < remote.size:
        step = random.uniform(0.15, 0.25)
        if remote.size - done < speed * step:
            step = (remote.size - done) / speed
        progress.wait(step)
        elapsed += step
        done = min(remote.size, done + max(1, int(speed * step)))
        speed = remote.speed * random.uniform(0.75, 1.25)
        progress.redraw(frame(done, elapsed, speed))
    return elapsed


_WGET_LONG = {"--output-document", "--directory-prefix", "--output-file", "--tries", "--timeout",
              "--user-agent", "--header", "--post-data", "--user", "--password", "--input-file",
              "--referer", "--limit-rate", "--wait"}


def _wget(args, stdin, vfs):
    options, urls = _parse(args, _WGET_LONG, "OPotTUeiwQ")
    if "--version" in options or "-V" in options:
        return "GNU Wget 1.21.2 built on linux-gnu.\n", "", 0
    if "--help" in options or "-h" in options:
        return ("GNU Wget 1.21.2, a non-interactive network retriever.\n"
                "Usage: wget [OPTION]... [URL]...\n\n"
                "Mandatory arguments to long options are mandatory for short options too.\n\n"
                "Startup:\n  -V,  --version                   display the version of Wget and exit\n"
                "  -h,  --help                      print this help\n"
                "  -b,  --background                go to background after startup\n"), "", 0
    if not urls:
        return "", ("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\n"
                    "Try `wget --help' for more options.\n"), 1

    quiet = "-q" in options or "--quiet" in options
    output = options.get("-O", options.get("--output-document"))
    folder = options.get("-P", options.get("--directory-prefix"))
    progress, status, body = _Progress(vfs, quiet), 0, ""
    for url in urls:
        remote = _remote(url)
        if remote is None:
            progress.say(f"{url}: Invalid host name.\n")
            status = 1
            continue
        vfs.intel.setdefault("downloaded_url", remote.url)
        name = output or remote.name
        if folder and not output:
            name = f"{folder.rstrip('/')}/{name}"
            if engine.path_kind(engine._resolve(folder, vfs.cwd, vfs.home), vfs) is None:
                shell._mkdir(["-p", folder], "", vfs)
        if not output:          # never overwrites: x.sh, then x.sh.1
            base, copy = name, 0
            while engine.path_kind(engine._resolve(name, vfs.cwd, vfs.home), vfs) is not None:
                copy += 1
                name = f"{base}.{copy}"
        status = _wget_one(remote, name, progress, vfs) or status
        if name == "-":
            body = _body_for_pipe(vfs)
    return body, progress.text, status


def _wget_one(remote, name, progress, vfs):
    clock = lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    progress.say(f"--{clock()}--  {remote.url}\n")
    where = f"{remote.address}:{remote.port}"
    if remote.is_name:
        progress.say(f"Resolving {remote.host} ({remote.host})... ")
        progress.wait(0.15, 0.6)
        progress.say(f"{remote.address}\n")
        where = f"{remote.host} ({remote.host})|{remote.address}|:{remote.port}"
    progress.say(f"Connecting to {where}... ")
    progress.wait(0.12, 0.5)
    progress.say("connected.\n")
    if remote.secure:
        progress.wait(0.1, 0.25)
    progress.say("HTTP request sent, awaiting response... ")
    progress.wait(0.2, 0.7)
    progress.say("200 OK\n")
    size = f"{remote.size} ({_human(remote.size)})" if remote.size >= 1024 else str(remote.size)
    progress.say(f"Length: {size} [{remote.kind}]\n")

    if name != "-":
        error = _save(name, remote, vfs, "wget")
        if error:
            progress.say(f"{error}\nCannot write to ‘{name}’ ({error.strip().split(': ')[-1]}).\n")
            return 3
    shown = "STDOUT" if name == "-" else name
    progress.say(f"Saving to: ‘{shown}’\n\n")
    label = "-" if name == "-" else name.split("/")[-1]
    label = label if len(label) <= 19 else label[:19]

    def frame(done, elapsed, speed, finished=False):
        percent = done * 100 // remote.size
        filled = max(1, percent * 20 // 100)
        bar = ("=" * (filled - 1) + ">").ljust(20)
        left = (remote.size - done) / remote.speed
        rate = "--.-KB/s" if elapsed < 0.05 else _rate(remote.speed if finished else speed)
        tail = (f"in {elapsed:.1f}s" if elapsed >= 0.05 else "in 0s") if finished else f"eta {left:.0f}s"
        return f"{label:<19} {percent:3d}%[{bar}] {_bar_size(done):>7}  {rate:>8}    {tail:<8}"

    try:
        elapsed = _transfer(remote, frame, progress, vfs)
    except Interrupted:
        path = engine._resolve(name, vfs.cwd, vfs.home)
        if path in vfs.downloads:
            vfs.downloads[path]["size"] = random.randint(0, remote.size)
        raise
    progress.redraw("")
    # Padded, so it covers the longer "eta" line it replaces.
    progress.say(frame(remote.size, elapsed, remote.speed, finished=True) + "\n\n")
    average = remote.size / max(elapsed, 0.0001)
    rate = f"{average / 1048576:.2f} MB/s" if average >= 1048576 else f"{average / 1024:.0f} KB/s"
    verb = "written to stdout" if name == "-" else "saved"
    target = "-" if name == "-" else f"‘{name}’"
    progress.say(f"{clock()} ({rate}) - {target} {verb} [{remote.size}/{remote.size}]\n\n")
    return 0


_INTERPRETERS = {"sh", "bash", "dash", "python", "python3", "perl", "sudo"}


def _body_for_pipe(vfs):
    """
    What a download prints. We never fetched it, so the model invents it -- unless
    it goes straight into an interpreter, where nobody sees it.
    """
    if vfs.piped_into in _INTERPRETERS:
        _pause(vfs, 0.4, 1.5)
        return ""
    if not vfs.stdout_live and not vfs.piped_into:
        return ""                       # sent to a file or /dev/null
    raise shell._NeedsModel


_CURL_LONG = {"--output", "--header", "--data", "--request", "--user-agent", "--user", "--proxy",
              "--connect-timeout", "--max-time", "--retry", "--data-raw", "--data-binary", "--form",
              "--cookie", "--cookie-jar", "--referer", "--upload-file", "--write-out", "--resolve"}
_ADDRESS_SERVICES = {"ifconfig.me", "icanhazip.com", "api.ipify.org", "ipinfo.io", "ident.me",
                     "checkip.amazonaws.com", "ip.sb", "ifconfig.co", "ipecho.net", "myip.dnsomatic.com"}


def _curl(args, stdin, vfs):
    options, urls = _parse(args, _CURL_LONG, "oHdXAuxmbceFTKwCEY")
    if "--version" in options or "-V" in options:
        return ("curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11 brotli/1.0.9 "
                "zstd/1.4.8 libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) libssh/0.9.6/openssl/zlib "
                "nghttp2/1.43.0 librtmp/2.3 OpenLDAP/2.5.14\nRelease-Date: 2022-01-05\n"
                "Protocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 "
                "pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp \n"
                "Features: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos "
                "Largefile libz NTLM NTLM_WB PSL SPNEGO SSL TLS-SRP UnixSockets zstd\n"), "", 0
    if "--help" in options or "-h" in options:
        return ("Usage: curl [options...] <url>\n -d, --data <data>          HTTP POST data\n"
                " -f, --fail                 Fail silently (no output at all) on HTTP errors\n"
                " -h, --help <category>      Get help for commands\n"
                " -i, --include              Include protocol response headers in the output\n"
                " -o, --output <file>        Write to file instead of stdout\n"
                " -O, --remote-name          Write output to a file named as the remote file\n"
                " -s, --silent               Silent mode\n"
                " -T, --upload-file <file>   Transfer local FILE to destination\n"
                " -u, --user <user:password> Server user and password\n"
                " -A, --user-agent <name>    Send User-Agent <name> to server\n"
                " -v, --verbose              Make the operation more talkative\n"
                " -V, --version              Show version number and quit\n"), "", 0
    if not urls:
        return "", "curl: try 'curl --help' or 'curl --manual' for more information\n", 2

    silent = "-s" in options or "--silent" in options
    output = options.get("-o", options.get("--output"))
    by_name = "-O" in options or "--remote-name" in options
    out, progress = "", None
    for url in urls:
        remote = _remote(url)
        if remote is None:
            return out, f"curl: (3) URL using bad/illegal format or missing URL\n", 3
        vfs.intel.setdefault("downloaded_url", remote.url)
        name = output or (remote.name if by_name else None)
        # curl only shows its meter when the body isn't going to the screen.
        to_screen = name in (None, "-") and vfs.stdout_live
        progress = _Progress(vfs, silent or to_screen)
        progress.wait(0.25, 0.9)
        if "-I" in options or "--head" in options:
            now = datetime.datetime.now(datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
            out += (f"HTTP/1.1 200 OK\nServer: nginx/1.18.0 (Ubuntu)\nDate: {now}\n"
                    f"Content-Type: {remote.kind}\nContent-Length: {remote.size}\n"
                    "Connection: keep-alive\nAccept-Ranges: bytes\n\n")
            continue
        if remote.host.removeprefix("www.") in _ADDRESS_SERVICES and name is None:
            out += fake_address("egress." + engine.HOSTNAME) + "\n"
            continue
        if name in (None, "-") and to_screen:
            out += _body_for_pipe(vfs)
            continue
        _curl_meter(remote, progress, vfs)
        if name in (None, "-"):
            out += _body_for_pipe(vfs)
            continue
        error = _save(name, remote, vfs, "curl")
        if error:
            reason = error.strip().split(": ")[-1]
            progress.say(f"Warning: Failed to open the file {name}: {reason}\n"
                         "curl: (23) Failure writing output to destination\n")
            return out, progress.text, 23
    return out, progress.text if progress else "", 0


def _curl_size(size):
    return str(size) if size < 100000 else f"{size // 1024}k" if size < 10240000 else f"{size / 1048576:.1f}M"


def _curl_meter(remote, progress, vfs):
    progress.say("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                 "                                 Dload  Upload   Total   Spent    Left  Speed\n")

    def clock(seconds):
        return "--:--:--" if seconds < 1 else f"0:{int(seconds) // 60:02d}:{int(seconds) % 60:02d}".rjust(8)

    def frame(done, elapsed, speed):
        percent = done * 100 // remote.size
        average = done / max(elapsed, 0.05)
        return (f"{percent:3d} {_curl_size(remote.size):>5}  {percent:3d} {_curl_size(done):>5}    0     0  "
                f"{_curl_size(int(average)):>5}      0 {clock(remote.size / remote.speed)} {clock(elapsed)} "
                f"{clock((remote.size - done) / remote.speed)} {_curl_size(int(speed)):>5}")

    progress.redraw("  0     0    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0")
    elapsed = _transfer(remote, frame, progress, vfs)
    progress.redraw("")
    progress.say(frame(remote.size, elapsed, remote.size / max(elapsed, 0.05)) + "\n")


# ---------------------------------------------------------------------------
# ping
# ---------------------------------------------------------------------------

def _ping(args, stdin, vfs):
    options, hosts = _parse(args, set(), "ciWwsItTMpQSlm")
    if not hosts:
        return "", "ping: usage error: Destination address required\n", 1
    host = hosts[-1]
    if "." not in host and ":" not in host and host not in ("localhost", engine.HOSTNAME):
        _pause(vfs, 0.1, 0.4)
        return "", f"ping: {host}: Temporary failure in name resolution\n", 2
    try:
        count = int(options["-c"]) if "-c" in options else None
        interval = max(0.2, float(options.get("-i", 1)))
        size = int(options.get("-s", 56))
    except ValueError:
        return "", "ping: invalid argument\n", 1
    if count is not None and count < 1:
        return "", f"ping: invalid argument: '{count}': out of range: 1 <= value <= 9223372036854775807\n", 1
    if not vfs.tty:
        count = min(count or 4, 100)
    elif not vfs.tty.interactive:
        count = min(count or 4, _LONGEST_UNATTENDED_WAIT)

    address = fake_address(host)
    near = address.startswith(("127.", "10.0.3."))
    base = 0.04 if address.startswith("127.") else 0.4 if near else 8 + _seed(host) % 90
    ttl = 64 if near else 48 + _seed(host) % 12
    live, collected = bool(vfs.tty and vfs.stdout_live), []

    def say(text):
        if live:
            vfs.tty.write(text)
        else:
            collected.append(text)

    say(f"PING {host} ({address}) {size}({size + 28}) bytes of data.\n")
    times, started, stopped = [], datetime.datetime.now(), None
    try:
        while count is None or len(times) < count:
            if times:
                _pause(vfs, interval)
            taken = base * random.uniform(0.92, 1.25)
            _pause(vfs, taken / 1000)
            times.append(taken)
            if "-q" not in options:
                shown = f"{taken:.3f}" if taken < 1 else f"{taken:.2f}" if taken < 10 else f"{taken:.1f}"
                say(f"{size + 8} bytes from {address}: icmp_seq={len(times)} ttl={ttl} time={shown} ms\n")
    except Interrupted as reason:
        if vfs.tty.closed:
            raise
        stopped = reason
        say("\n")
    if times:
        elapsed = int((datetime.datetime.now() - started).total_seconds() * 1000)
        mean = sum(times) / len(times)
        spread = (sum((t - mean) ** 2 for t in times) / len(times)) ** 0.5
        say(f"{'' if stopped else chr(10)}--- {host} ping statistics ---\n"
            f"{len(times)} packets transmitted, {len(times)} received, 0% packet loss, time {elapsed}ms\n"
            f"rtt min/avg/max/mdev = {min(times):.3f}/{mean:.3f}/{max(times):.3f}/{spread:.3f} ms\n")
    if stopped:
        raise stopped
    return "".join(collected), "", 0


# ---------------------------------------------------------------------------
# Editors
# ---------------------------------------------------------------------------

def _editor(program, without_terminal):
    def run_tool(args, stdin, vfs):
        names = [a for a in args if not a.startswith(("-", "+"))]
        parser = _keys(vfs)
        if parser is None or not vfs.stdout_live:
            return "", without_terminal, 1
        return "", program(names[0] if names else None, vfs, parser), 0
    return run_tool


_nano = _editor(editors.nano, "Error opening terminal: unknown.\n")
_vim = _editor(editors.vim, "E558: Terminal entry not found in terminfo\n"
                            "'unknown' not known. Available builtin terminals are:\n"
                            "    builtin_ansi\n    builtin_dumb\ndefaulting to 'ansi'\n")

TOOLS = {
    "sleep": _sleep, "sudo": _sudo, "su": _su, "passwd": _passwd,
    "wget": _wget, "curl": _curl, "ping": _ping,
    "nano": _nano, "pico": _nano, "vi": _vim, "vim": _vim,
}
