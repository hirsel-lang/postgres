#!/usr/bin/env python3
"""Check frontend wire messages against a scripted TLS PostgreSQL peer."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CERTS = ROOT / "tests" / "tls"
CASES = (
    "short", "negative", "large", "tag", "nonce", "signature", "alpn",
    "short-row", "trailing", "reuse", "ssl-refused", "ssl-extra", "cancel",
)
DESCRIPTION = struct.pack("!h2sIhIhih", 1, b"x\0", 0, 0, 23, 4, -1, 0)
SQL_ERROR = b"SERROR\0VERROR\0C22012\0Mdivision by zero\0Dscripted detail\0\0"


def packet(tag, body=b""):
    return tag + struct.pack("!I", len(body) + 4) + body


def send(peer, tag, body=b""):
    peer.sendall(packet(tag, body))


def read(peer, size):
    data = bytearray()
    while len(data) < size:
        chunk = peer.recv(size - len(data))
        assert chunk, (size, data)
        data.extend(chunk)
    return bytes(data)


def expect(peer, tag, body=b""):
    actual, length = struct.unpack("!cI", read(peer, 5))
    assert actual == tag, (tag, actual)
    assert 4 <= length <= 1024, length
    assert (found := read(peer, length - 4)) == body, (tag, body, found)


def ended(peer):
    try:
        assert peer.recv(1) == b"", "expected stream retirement"
    except (ConnectionResetError, ssl.SSLEOFError):
        pass


def authenticate(peer, name):
    startup = b"\x00\x03\x00\x00user\0user\0database\0postgres\0client_encoding\0UTF8\0\0"
    assert read(peer, 4 + len(startup)) == struct.pack("!I", 4 + len(startup)) + startup

    # No body follows an invalid header. A client reading one must time out.
    malformed = {
        "short": b"R\x00\x00\x00\x03", "negative": b"R\xff\xff\xff\xff",
        "large": b"R\x7f\xff\xff\xff", "tag": b"?\x00\x00\x00\x04",
    }
    if name in malformed:
        header = malformed[name]
        peer.sendall(header[:2])
        peer.sendall(header[2:])
        ended(peer)
        return False

    # RFC 7677's salt, nonce and password with PostgreSQL's empty SCRAM name.
    first = b"y,,n=,r=rOprNGfwEbeRWgbNEkqO"
    send(peer, b"R", b"\x00\x00\x00\x0aSCRAM-SHA-256\0\0")
    expect(peer, b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first)
    nonce = b"r=rOprNGfwEbeRWgbNEkqO"
    if name != "nonce":
        nonce += b"%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
    send(peer, b"R", b"\x00\x00\x00\x0b" + nonce + b",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
    if name == "nonce":
        ended(peer)
        return False

    expect(peer, b"p", b"c=eSws," + nonce + b",p=VpuC5DGQa5ro9tXE9MnKs69NH1nxnuregZZcclqIGfM=")
    verifier = b"v=FOmOj9BpTGwvnzwBtWQjBaPmVxT9I8IeHBOhcIPu3us="
    if name == "signature":
        verifier = verifier[:2] + b"4" + verifier[3:]
    peer.sendall(
        packet(b"R", b"\x00\x00\x00\x0c" + verifier)
        + packet(b"R", bytes(4)) + packet(b"S", b"client_encoding\0UTF8\0")
        + packet(b"K", bytes.fromhex("123456789abcdef0")) + packet(b"Z", b"I")
    )
    return True


class Statements:
    """The statements one connection has named, and those it must close."""

    def __init__(self):
        self.names, self.count, self.unwanted = {}, 0, []

    def name(self, sql):
        self.count += 1
        digits = (b"abcdefghijklmnop"[self.count >> shift & 15] for shift in range(28, -4, -4))
        self.names[sql] = b"hirsel_" + bytes(digits) + b"\0"
        return self.names[sql]


def expect_parse(peer, known, sql):
    name = known.name(sql)
    unwanted, known.unwanted = known.unwanted, []
    for old in unwanted:
        expect(peer, b"C", b"S" + old)
    expect(peer, b"P", name + sql + bytes(3))
    expect(peer, b"D", b"S" + name)
    expect(peer, b"H")
    for _ in unwanted:
        send(peer, b"3")


def begin(peer, known, sql, rows=True):
    # A statement this connection has prepared takes one flight.
    if sql not in known.names:
        expect_parse(peer, known, sql)
        send(peer, b"1")
        send(peer, b"t", bytes(2))
        if rows:
            send(peer, b"T", DESCRIPTION)
        else:
            send(peer, b"n")
    formats = b"\x00\x01\x00\x01" if rows else bytes(2)
    expect(peer, b"B", b"\0" + known.names[sql] + bytes(4) + formats)
    expect(peer, b"E", bytes(5))
    expect(peer, b"S")
    send(peer, b"2")


def row(peer, number):
    send(peer, b"D", struct.pack("!hIi", 1, 4, number))


def query(peer, known, sql, number, status):
    begin(peer, known, sql)
    row(peer, number)
    send(peer, b"C", b"SELECT 1\0")
    send(peer, b"Z", status)


def command(peer, known, sql, tag, status):
    begin(peer, known, sql, rows=False)
    send(peer, b"C", tag + b"\0")
    send(peer, b"Z", status)


def recover(peer):
    known = Statements()
    begin(peer, known, b"SELECT 1 / x FROM inputs")
    send(peer, b"A", b"\0\0\0\x01channel\0payload\0")
    send(peer, b"N", b"SNOTICE\0VNOTICE\0C00000\0Mscripted notice\0\0")
    send(peer, b"S", b"standard_conforming_strings\0off\0")
    row(peer, 7)
    send(peer, b"E", SQL_ERROR)
    send(peer, b"Z", b"I")
    query(peer, known, b"SELECT 42", 42, b"I")

    begin(peer, known, b"SELECT 'late'")
    send(peer, b"C", b"SELECT 0\0")
    send(peer, b"E", SQL_ERROR)
    send(peer, b"Z", b"I")

    command(peer, known, b"BEGIN", b"BEGIN", b"T")
    command(peer, known, b"SAVEPOINT recover", b"SAVEPOINT", b"T")
    begin(peer, known, b"SELECT 1 / x FROM inputs")
    send(peer, b"E", SQL_ERROR)
    send(peer, b"Z", b"E")
    expect_parse(peer, known, b"SELECT 1")
    send(peer, b"E", b"VERROR\0C25P02\0Mcurrent transaction is aborted\0\0")
    expect(peer, b"S")
    send(peer, b"Z", b"E")
    known.unwanted.append(known.names.pop(b"SELECT 1"))
    command(peer, known, b"ROLLBACK TO SAVEPOINT recover", b"ROLLBACK", b"T")
    query(peer, known, b"SELECT 1", 1, b"T")
    command(peer, known, b"ROLLBACK", b"ROLLBACK", b"I")
    expect(peer, b"X")
    ended(peer)


def context(alpn):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(CERTS / "alpha.pem", CERTS / "alpha.key.pem")
    if alpn:
        tls.set_alpn_protocols(["postgresql"])
    return tls


def accept(listener):
    peer, _ = listener.accept()
    peer.settimeout(15)
    return peer


def serve(listener):
    tls, no_alpn = context(True), context(False)
    for name in CASES:
        with accept(listener) as raw:
            if name in ("ssl-refused", "ssl-extra"):
                assert read(raw, 8) == bytes.fromhex("0000000804d2162f")
                raw.sendall(b"N" if name == "ssl-refused" else b"S!")
                ended(raw)
                continue
            with (no_alpn if name == "alpn" else tls).wrap_socket(raw, server_side=True) as peer:
                if name == "alpn":
                    ended(peer)
                elif authenticate(peer, name):
                    if name == "signature":
                        ended(peer)
                    elif name == "reuse":
                        recover(peer)
                    elif name == "cancel":
                        with accept(listener) as cancel_raw:
                            cancel = tls.wrap_socket(cancel_raw, server_side=True)
                            with cancel:
                                assert read(cancel, 16) == bytes.fromhex(
                                    "0000001004d2162e123456789abcdef0"
                                )
                                # unwrap sends close_notify and waits for peer retirement.
                                try:
                                    cancel.unwrap().close()
                                except (ConnectionResetError, ssl.SSLEOFError):
                                    pass
                        query(peer, Statements(), b"SELECT 42", 42, b"I")
                        ended(peer)
                    else:
                        begin(peer, Statements(), b"SELECT 1")
                        payload = {
                            "short-row": bytes.fromhex("00017fffffff"),
                            "trailing": bytes.fromhex("0001000000040000000199"),
                        }
                        send(peer, b"D", payload[name])
                        ended(peer)


def check_direct(compiler, directory):
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(15)
        port = listener.getsockname()[1]
        exe = directory / "postgres-peer"
        subprocess.run(
            [compiler, "build", ".", "--entry", "hirsel.ai/postgres@1/postgres/main",
             "--frozen", "--set", "build.root_limit=1048576", "--grant", "Clock",
             "--grant", f"Net=Connect 127.0.0.1/32 {port}-{port};Tls alpha.test {port}-{port} System",
             "--grant", "Secret:password=file:password.key tls_send(alpha.test)", "-o", exe.name],
            cwd=directory, check=True,
        )
        (directory / "password.key").write_text("pencil")
        env = os.environ | {"SSL_CERT_FILE": str(CERTS / "ca.pem")}
        env.pop("SSL_CERT_DIR", None)
        with ThreadPoolExecutor(max_workers=1) as threads:
            result = threads.submit(serve, listener)
            for name in CASES:
                subprocess.run([exe, name, str(port)], cwd=directory, env=env, check=True, timeout=15)
            result.result()


def main():
    compiler = os.environ.get("HIRSEL", "hirsel")
    stage = ROOT / "tests" / "stage"
    with tempfile.TemporaryDirectory(dir=stage, prefix="postgres-peer-") as work:
        directory = Path(work)
        helper = directory / "prepare-peer"
        subprocess.run(
            [compiler, "build", ".", "--frozen", "--dir", ".", "--dir", directory.relative_to(ROOT),
             "-o", helper.relative_to(stage)], cwd=stage, check=True,
        )
        subprocess.run([helper], cwd=ROOT, check=True)
        subprocess.run([compiler, "lock", "."], cwd=directory, check=True)
        check_direct(compiler, directory)
        print(f"direct: {len(CASES)} scripted peer cases passed")


if __name__ == "__main__":
    main()
