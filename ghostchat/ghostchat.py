#!/usr/bin/env python3
"""ghostchat - private group chat in the terminal. No accounts, no logs.

  ./ghostchat.py host          create a room over Tor and print an invite
  ./ghostchat.py join          join a room (asks for the invite)
  ./ghostchat.py host --lan    local network only, no Tor (IPs are visible)

Needs: python3 (3.11+), the 'cryptography' package, and 'tor' (unless --lan).
"""
import argparse, asyncio, base64, codecs, hashlib, hmac, os, resource, secrets
import shutil, signal, socket, struct, subprocess, sys, tempfile, termios
import time, tty
import unicodedata
from getpass import getpass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

PLAIN = 1024                  # every message is padded to this size
FRAME = 12 + PLAIN + 16       # nonce + ciphertext + tag
HEAD = 32 + 8 + 64 + 2        # public key, counter, signature, length
MAX_CLIENTS = 32
HEARTBEAT, EXPIRE = 45, 150
ONION_PORT = 80


def subkey(secret, label):
    return hmac.new(secret, b"ghostchat-v1 " + label, hashlib.sha256).digest()


def clean(text, limit=None):
    """Remove control characters so nobody can send terminal escape codes."""
    return "".join(c for c in text if c.isprintable())[:limit]


# ---------------------------------------------------------------- encryption
class Crypto:
    """Room key encrypts; a throwaway per-session key signs each message."""

    def __init__(self, secret):
        self.box = ChaCha20Poly1305(subkey(secret, b"messages"))
        self.sign = Ed25519PrivateKey.generate()
        self.me = self.sign.public_key().public_bytes_raw()
        self.counter = 0
        self.seen = {}

    def seal(self, kind, text):
        body = kind + text.encode()
        self.counter += 1
        ctr = struct.pack(">Q", self.counter)
        sig = self.sign.sign(self.me + ctr + body)
        plain = self.me + ctr + sig + struct.pack(">H", len(body)) + body
        if len(plain) > PLAIN:
            raise ValueError("message too long")
        nonce = secrets.token_bytes(12)
        return nonce + self.box.encrypt(nonce, plain.ljust(PLAIN, b"\0"), None)

    def open(self, frame):
        """Return (sender, kind, text), or None if forged, replayed or junk."""
        try:
            plain = self.box.decrypt(frame[:12], frame[12:], None)
            pub, ctr, sig = plain[:32], plain[32:40], plain[40:104]
            size = struct.unpack(">H", plain[104:106])[0]
            body = plain[HEAD:HEAD + size]
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, pub + ctr + body)
            number = struct.unpack(">Q", ctr)[0]
            if number <= self.seen.get(pub, 0):
                return None
            text = body[1:].decode()
        except (InvalidTag, InvalidSignature, ValueError):
            return None
        self.seen[pub] = number
        return pub, body[:1], text


# --------------------------------------------------------------------- relay
class Relay:
    """Forwards encrypted frames between members. Stores and logs nothing."""

    def __init__(self, secret):
        self.auth = subkey(secret, b"auth")
        self.clients = set()
        self.pending = 0

    async def handle(self, reader, writer):
        joined = False
        try:
            if self.pending + len(self.clients) >= MAX_CLIENTS:
                return
            self.pending += 1
            try:
                challenge = secrets.token_bytes(32)
                writer.write(challenge)
                async with asyncio.timeout(60):
                    answer = await reader.readexactly(32)
            finally:
                self.pending -= 1
            good = hmac.digest(self.auth, challenge, "sha256")
            if not hmac.compare_digest(answer, good):
                return
            writer.write(b"\x01")
            self.clients.add(writer)
            joined = True
            while True:
                frame = await reader.readexactly(FRAME)
                for other in list(self.clients):
                    if other is writer:
                        continue
                    if other.transport.get_write_buffer_size() > 1 << 20:
                        other.transport.abort()      # stuck client
                    else:
                        other.write(frame)
        except (OSError, EOFError, TimeoutError):
            pass
        finally:
            if joined:
                self.clients.discard(writer)
            writer.close()


# ----------------------------------------------------------------------- tor
async def start_tor(workdir, *options):
    """Run a private, temporary Tor process that dies with this program."""
    if not shutil.which("tor"):
        sys.exit("Tor is not installed (try: sudo dnf install tor), or use --lan.")
    empty = os.path.join(workdir, "torrc")      # ignore any system-wide config
    open(empty, "w").close()
    proc = await asyncio.create_subprocess_exec(
        "tor", "--defaults-torrc", empty, "-f", empty,
        "--DataDirectory", os.path.join(workdir, "data"),
        "--Log", "notice stdout",
        "--__OwningControllerProcess", str(os.getpid()), *options,
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT, start_new_session=True)
    tail = []
    try:
        async with asyncio.timeout(180):
            while line := (await proc.stdout.readline()).decode(errors="replace"):
                tail = (tail + [line])[-8:]
                if "Bootstrapped " in line:
                    pct = line.split("Bootstrapped ")[1].split("%")[0]
                    print(f"\r  connecting to Tor... {pct}%  ", end="", flush=True)
                    if pct == "100":
                        print()
                        break
            else:
                sys.exit("\nTor failed to start:\n" + "".join(tail))
    except TimeoutError:
        proc.terminate()
        sys.exit("\nTor could not connect:\n" + "".join(tail))

    async def drain():
        while await proc.stdout.read(4096):
            pass
    return proc, asyncio.create_task(drain())


async def connect_onion(socks_path, host, port):
    reader, writer = await asyncio.open_unix_connection(socks_path)
    try:
        writer.write(b"\x05\x01\x00")
        if await reader.readexactly(2) != b"\x05\x00":
            raise OSError("Tor proxy refused")
        name = host.encode()
        writer.write(b"\x05\x01\x00\x03" + bytes([len(name)]) + name
                     + struct.pack(">H", port))
        reply = await reader.readexactly(4)
        if reply[1]:
            raise OSError("room not reachable")
        size = {1: 4, 4: 16}.get(reply[3])
        if size is None:
            size = (await reader.readexactly(1))[0]
        await reader.readexactly(size + 2)
        return reader, writer
    except BaseException:
        writer.close()
        raise


# ------------------------------------------------------------------ terminal
def width(text):
    return sum(0 if unicodedata.combining(c) else
               2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


class Screen:
    """One-line editor at the bottom, messages scrolling above it."""

    def __init__(self, on_line, on_quit):
        self.on_line, self.on_quit = on_line, on_quit
        self.buf, self.pos, self.esc = "", 0, ""
        self.decode = codecs.getincrementaldecoder("utf-8")("replace").decode

    def __enter__(self):
        self.saved = termios.tcgetattr(0)
        tty.setcbreak(0)
        # Alternate screen: the chat vanishes from the terminal on exit.
        sys.stdout.write("\033[?1049h\033[2J\033[H")
        asyncio.get_running_loop().add_reader(0, self.read)
        self.draw()
        return self

    def __exit__(self, *_):
        asyncio.get_running_loop().remove_reader(0)
        sys.stdout.write("\033[2J\033[H\033[?1049l")
        sys.stdout.flush()
        termios.tcsetattr(0, termios.TCSADRAIN, self.saved)

    def draw(self):
        room = max(shutil.get_terminal_size().columns - 4, 8)
        left, right = self.buf[:self.pos], self.buf[self.pos:]
        while width(left) > room:
            left = left[1:]
        while width(left + right) > room:
            right = right[:-1]
        back = f"\033[{width(right)}D" if right else ""
        sys.stdout.write(f"\r\033[K> {left}{right}{back}")
        sys.stdout.flush()

    def show(self, text):
        sys.stdout.write(f"\r\033[K{text}\n")
        self.draw()

    def info(self, text):
        self.show(f"\033[2m* {text}\033[0m")

    def clear(self):
        sys.stdout.write("\033[2J\033[H")
        self.draw()

    def read(self):
        data = os.read(0, 4096)
        if not data:
            return self.on_quit()
        for c in self.decode(data):
            self.key(c)
        self.draw()

    def key(self, c):
        if self.esc or c == "\033":
            self.esc += c
            if len(self.esc) > 2 and "@" <= c <= "~":
                end = len(self.buf)
                self.pos = {"\033[D": max(self.pos - 1, 0), "\033[H": 0,
                            "\033[C": min(self.pos + 1, end),
                            "\033[F": end}.get(self.esc, self.pos)
                self.esc = ""
            elif len(self.esc) == 2 and c not in "[O":
                self.esc = ""
        elif c in "\r\n":
            line, self.buf, self.pos = self.buf.strip(), "", 0
            if line:
                self.on_line(line)
        elif c in "\x7f\b":
            if self.pos:
                self.buf = self.buf[:self.pos - 1] + self.buf[self.pos:]
                self.pos -= 1
        elif c == "\x15":                                   # Ctrl-U
            self.buf, self.pos = self.buf[self.pos:], 0
        elif c == "\x04":                                   # Ctrl-D
            if not self.buf:
                self.on_quit()
        elif c.isprintable():
            self.buf = self.buf[:self.pos] + c + self.buf[self.pos:]
            self.pos += 1


# ---------------------------------------------------------------------- chat
class Chat:
    def __init__(self, secret, name, connect, invite=None):
        self.secret, self.name, self.invite = secret, name, invite
        self.connect = connect
        self.crypto = Crypto(secret)
        self.people = {}                        # public key -> (name, last seen)
        self.writer = None
        self.done = asyncio.Event()

    def label(self, pub, name):
        tag = hashlib.sha256(pub).hexdigest()
        color = 31 + int(tag[:2], 16) % 6
        return f"\033[1;{color}m{name}\033[0m\033[2m#{tag[:6]}\033[0m"

    def send(self, kind, text=""):
        if not self.writer or self.writer.is_closing():
            return False
        self.writer.write(self.crypto.seal(kind, text))
        return True

    def on_line(self, line):
        if line == "/quit":
            self.done.set()
        elif line == "/clear":
            self.screen.clear()
        elif line == "/who":
            self.screen.info("you are " + self.label(self.crypto.me, self.name))
            for pub, (name, _) in self.people.items():
                self.screen.info("here: " + self.label(pub, name))
        elif line == "/invite" and self.invite:
            self.screen.info("invite: " + self.invite)
        elif line.startswith("/"):
            self.screen.info("commands: /who /clear /quit"
                             + (" /invite" if self.invite else ""))
        else:
            for i in range(0, len(line), 200):  # 200 chars always fit a frame
                part = line[i:i + 200]
                if self.send(b"M", part):
                    self.message(self.crypto.me, self.name, part)
                else:
                    self.screen.info("not connected, NOT sent: " + part)

    def message(self, pub, name, text):
        stamp = time.strftime("%H:%M")
        self.screen.show(f"\033[2m{stamp}\033[0m {self.label(pub, name)}: {text}")

    def receive(self, frame):
        opened = self.crypto.open(frame)
        if not opened:
            return
        pub, kind, text = opened
        text = clean(text)
        known = self.people.get(pub)
        if kind == b"L":
            if self.people.pop(pub, None):
                self.screen.info(self.label(pub, known[0]) + " left")
        elif kind in (b"J", b"H"):
            name = known[0] if known else text[:20] or "anon"
            self.people[pub] = (name, time.monotonic())
            if not known:
                self.screen.info(self.label(pub, name) + " is here")
            if kind == b"J":
                self.send(b"H", self.name)      # introduce ourselves
        elif kind == b"M":
            name = known[0] if known else "unknown"
            self.message(pub, name, text)

    async def session(self):
        reader, writer = await self.connect()
        try:
            async with asyncio.timeout(60):
                challenge = await reader.readexactly(32)
                writer.write(hmac.digest(subkey(self.secret, b"auth"),
                                         challenge, "sha256"))
                await reader.readexactly(1)
            self.writer = writer
            self.send(b"J", self.name)
            self.screen.info("connected, messages are end-to-end encrypted")
            while True:
                self.receive(await reader.readexactly(FRAME))
        finally:
            self.writer = None
            writer.close()

    async def stay_connected(self):
        self.screen.info("connecting... (a new Tor room can take a minute)")
        while True:
            try:
                await self.session()
            except (OSError, EOFError, TimeoutError):
                pass
            self.screen.info("no connection to the room, retrying...")
            await asyncio.sleep(5)

    async def heartbeat(self):
        while True:
            await asyncio.sleep(HEARTBEAT)
            self.send(b"H", self.name)
            for pub, (name, seen) in list(self.people.items()):
                if time.monotonic() - seen > EXPIRE:
                    del self.people[pub]
                    self.screen.info(self.label(pub, name) + " timed out")

    async def run(self):
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            loop.add_signal_handler(sig, self.done.set)
        with Screen(self.on_line, self.done.set) as self.screen:
            if self.invite:
                self.screen.info("share this invite PRIVATELY, it is the key to the room:")
                self.screen.show(self.invite)
            self.screen.info("type to chat, /who /clear /quit")
            tasks = [asyncio.create_task(self.stay_connected()),
                     asyncio.create_task(self.heartbeat()),
                     asyncio.create_task(self.done.wait())]
            try:
                finished, _ = await asyncio.wait(
                    tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in finished:
                    task.result()               # surface unexpected errors
                if self.send(b"L"):
                    try:
                        async with asyncio.timeout(2):
                            await self.writer.drain()
                            await asyncio.sleep(0.3)
                    except (OSError, TimeoutError):
                        pass
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)


def lan_ip():
    """Local address, preferring the real network card over a VPN."""
    try:
        words = subprocess.run(["ip", "-4", "route", "show", "default"],
                               capture_output=True, text=True).stdout.split()
        if "src" in words:
            return words[words.index("src") + 1]
    except OSError:
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.168.255.254", 9))   # picks a route, sends nothing
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def parse_invite(text):
    try:
        address, key = text.strip().split("/")
        host, port = address.rsplit(":", 1)
        secret = base64.urlsafe_b64decode(key + "=")
        if len(secret) != 32 or not host:
            raise ValueError
        return host, int(port), secret
    except ValueError:
        sys.exit("That is not a valid invite.")


async def main_async(args, invite):
    # RAM-backed directory, so Tor's temporary keys avoid the disk.
    ram = next((d for d in (os.environ.get("XDG_RUNTIME_DIR"), "/dev/shm")
                if d and os.access(d, os.W_OK)), None)
    tor = None
    with tempfile.TemporaryDirectory(prefix="gc-", dir=ram) as work:
        try:
            if args.mode == "host":
                secret = secrets.token_bytes(32)
                relay = Relay(secret)
                path = os.path.join(work, "relay")
                await asyncio.start_unix_server(relay.handle, path)
                if args.lan:
                    ip = args.address or lan_ip()
                    await asyncio.start_server(relay.handle, ip, args.port)
                    address = f"{ip}:{args.port}"
                else:
                    hs = os.path.join(work, "hs")
                    tor = await start_tor(
                        work, "--SocksPort", "0", "--HiddenServiceDir", hs,
                        "--HiddenServicePort", f"{ONION_PORT} unix:{path}")
                    with open(os.path.join(hs, "hostname")) as f:
                        address = f"{f.read().strip()}:{ONION_PORT}"
                key = base64.urlsafe_b64encode(secret).decode().rstrip("=")
                link = f"{address}/{key}"
                connect = lambda: asyncio.open_unix_connection(path)
            else:
                host, port, secret = invite
                link = None
                if host.endswith(".onion"):
                    socks = os.path.join(work, "socks")
                    tor = await start_tor(work, "--SocksPort", f"unix:{socks}")
                    connect = lambda: connect_onion(socks, host, port)
                elif args.lan:
                    connect = lambda: asyncio.open_connection(host, port)
                else:
                    sys.exit("This invite is not a Tor room, so your IP would be "
                             "visible. Use 'join --lan' to accept that.")
            await Chat(secret, args.name, connect, link).run()
        finally:
            if tor and tor[0].returncode is None:
                tor[0].terminate()
                try:
                    async with asyncio.timeout(5):
                        await tor[0].wait()
                except TimeoutError:
                    tor[0].kill()
                    await tor[0].wait()


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=["host", "join"])
    p.add_argument("--name", help="nickname (default: random)")
    p.add_argument("--lan", action="store_true", help="direct connection, no Tor")
    p.add_argument("--port", type=int, default=7777, help="port for host --lan")
    p.add_argument("--address", help="IP for host --lan (default: detected)")
    args = p.parse_args()
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("Run this in an interactive terminal.")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))    # no crash dumps
    args.name = clean(args.name or "", 20) or "anon-" + secrets.token_hex(2)
    # Asked for, not an argument: keeps it out of shell history and `ps`.
    try:
        invite = (parse_invite(getpass("Paste invite (hidden): "))
                  if args.mode == "join" else None)
        asyncio.run(main_async(args, invite))
    except (KeyboardInterrupt, EOFError):
        print()


if __name__ == "__main__":
    main()
