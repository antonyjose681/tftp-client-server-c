#!/usr/bin/env python3
"""
End-to-end integration test suite for the RFC 1350 TFTP server and client.

Verifies:
  1. Octet GET/PUT with binary payloads (0B, 512B, 513B, 1024B, 15KB, 180KB)
  2. Netascii GET/PUT round-trips and raw wire CRLF verification
  3. RFC 1350 error handling (File not found, File already exists, overwrite flag,
     Access violation / path traversal, Illegal op / unsupported mode, Unknown TID)
  4. Per-connection forked worker TID port allocation (20000+)
  5. Concurrent multi-client GET/PUT transfers
  6. Packet loss & retransmission recovery via an inline UDP fault-injection proxy
  7. Interactive CLI commands (auto-connect, mode, status, help, multiple transfers, bye)
"""

import hashlib
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_BIN = os.path.join(REPO_ROOT, "bin", "tftp_server")
CLIENT_BIN = os.path.join(REPO_ROOT, "bin", "tftp_client")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(root_dir: str, port: int, tid_start: int = 25000,
                 overwrite: bool = False, timeout_ms: int = 500, retries: int = 5):
    cmd = [
        SERVER_BIN,
        "-p", str(port),
        "-d", root_dir,
        "-t", str(tid_start),
        "-T", str(timeout_ms),
        "-r", str(retries),
    ]
    if overwrite:
        cmd.append("-o")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.25)
    assert proc.poll() is None, f"Server failed to start: {proc.stderr.read()}"
    return proc


def stop_server(proc: subprocess.Popen):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_client(commands: str, cwd: str, extra_args=None, timeout: int = 15):
    cmd = [CLIENT_BIN, "-T", "500", "-r", "5"]
    if extra_args:
        cmd.extend(extra_args)
    res = subprocess.run(
        cmd,
        input=commands,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return res


def test_octet_transfers_and_edge_sizes(server_dir: str, client_dir: str, port: int):
    print("  [RUN ] test_octet_transfers_and_edge_sizes")
    sizes = [
        ("empty.bin", 0),
        ("exact_512.bin", 512),
        ("size_513.bin", 513),
        ("exact_1024.bin", 1024),
        ("binary_15k.bin", 15360 + 77),
        ("large_180k.bin", 180 * 1024 + 13),
    ]

    # Test PUT (upload) and GET (download) for every edge size
    cmds = [f"connect 127.0.0.1 {port}", "mode octet"]
    for name, size in sizes:
        local_src = os.path.join(client_dir, f"src_{name}")
        with open(local_src, "wb") as f:
            if size > 0:
                # Include all byte values 0x00..0xFF including CR/LF/NUL
                data = bytes((i * 37 + 13) & 0xFF for i in range(size))
                f.write(data)
        cmds.append(f"put src_{name} {name}")
        cmds.append(f"get {name} dst_{name}")
    cmds.append("bye")

    res = run_client("\n".join(cmds) + "\n", cwd=client_dir)
    assert res.returncode == 0, f"Client exited {res.returncode}:\n{res.stdout}\n{res.stderr}"
    assert "ERROR:" not in res.stdout, f"Unexpected client error:\n{res.stdout}"

    for name, size in sizes:
        src_p = os.path.join(client_dir, f"src_{name}")
        srv_p = os.path.join(server_dir, name)
        dst_p = os.path.join(client_dir, f"dst_{name}")
        assert os.path.exists(srv_p), f"Server missing uploaded {name}"
        assert os.path.exists(dst_p), f"Client missing downloaded {name}"
        assert os.path.getsize(srv_p) == size
        assert os.path.getsize(dst_p) == size
        assert sha256_file(src_p) == sha256_file(srv_p) == sha256_file(dst_p), f"Hash mismatch for {name}"
    print("  [PASS] test_octet_transfers_and_edge_sizes")


def test_netascii_mode_and_wire_crlf(server_dir: str, client_dir: str, port: int):
    print("  [RUN ] test_netascii_mode_and_wire_crlf")
    # Build multi-block Unix text file with LF lines and a boundary-spanning newline
    text = ("Line with Unix LF\n" * 60) + ("X" * 511 + "\nAfter boundary\n")
    local_txt = os.path.join(client_dir, "notes.txt")
    with open(local_txt, "wb") as f:
        f.write(text.encode("utf-8"))

    # Default mode is netascii
    cmds = f"connect 127.0.0.1 {port}\nput notes.txt\nget notes.txt downloaded_notes.txt\nquit\n"
    res = run_client(cmds, cwd=client_dir)
    assert res.returncode == 0
    assert "Transfer Mode: netascii" in res.stdout
    assert "ERROR:" not in res.stdout, res.stdout

    srv_txt = os.path.join(server_dir, "notes.txt")
    dst_txt = os.path.join(client_dir, "downloaded_notes.txt")
    assert sha256_file(local_txt) == sha256_file(srv_txt) == sha256_file(dst_txt)

    # Verify wire format actually sends \r\n over UDP in netascii mode
    tiny_srv = os.path.join(server_dir, "wire_check.txt")
    with open(tiny_srv, "wb") as f:
        f.write(b"hello\nworld\n")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        rrq = struct.pack("!H", 1) + b"wire_check.txt\x00netascii\x00"
        sock.sendto(rrq, ("127.0.0.1", port))
        pkt, peer = sock.recvfrom(1024)
        op, block = struct.unpack("!HH", pkt[:4])
        assert op == 3 and block == 1
        assert pkt[4:] == b"hello\r\nworld\r\n", f"Expected CRLF wire bytes, got {pkt[4:]!r}"
        # Verify server responded from child TID port (different from listening port)
        assert peer[1] != port and peer[1] >= 25000, f"Unexpected server TID port: {peer[1]}"
        sock.sendto(struct.pack("!HH", 4, 1), peer)

    print("  [PASS] test_netascii_mode_and_wire_crlf")


def test_error_handling_and_security(server_dir: str, client_dir: str, port: int):
    print("  [RUN ] test_error_handling_and_security")
    # Seed an existing file on server
    existing_path = os.path.join(server_dir, "existing.txt")
    with open(existing_path, "wb") as f:
        f.write(b"original content\n")

    local_existing = os.path.join(client_dir, "existing.txt")
    with open(local_existing, "wb") as f:
        f.write(b"attempt overwrite\n")

    # 1. Unconnected get, File not found, File already exists, obsolete mail mode, invalid command
    cmds = (
        "get missing.txt\n"
        f"connect 127.0.0.1 {port}\n"
        "get nonexistent_file.dat\n"
        "put existing.txt\n"
        "mode mail\n"
        "bogus_command\n"
        "help\n"
        "status\n"
        "exit\n"
    )
    res = run_client(cmds, cwd=client_dir)
    assert res.returncode == 0
    assert "ERROR: Not connected to server" in res.stdout
    assert "ERROR: File not found" in res.stdout
    assert "ERROR: File already exists" in res.stdout
    assert "Mail mode is obsolete" in res.stdout
    assert "Invalid command" in res.stdout

    # Crucial check: failed GET must NOT create an empty file locally!
    assert not os.path.exists(os.path.join(client_dir, "nonexistent_file.dat")), \
        "Client left behind an empty file after File not found error!"

    # Original server file must remain unmodified
    with open(existing_path, "rb") as f:
        assert f.read() == b"original content\n"

    # 2. Raw protocol tests: path traversal, unsupported mode, invalid opcode, unknown TID
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.0)

        # Path traversal RRQ -> Error 2 (Access violation)
        pkt = struct.pack("!H", 1) + b"../../etc/passwd\x00octet\x00"
        s.sendto(pkt, ("127.0.0.1", port))
        resp, _ = s.recvfrom(1024)
        op, err_code = struct.unpack("!HH", resp[:4])
        assert op == 5 and err_code == 2, f"Expected Access Violation (2), got op={op}, code={err_code}"

        # Path traversal WRQ -> Error 2 (Access violation)
        pkt = struct.pack("!H", 2) + b"../evil.txt\x00octet\x00"
        s.sendto(pkt, ("127.0.0.1", port))
        resp, _ = s.recvfrom(1024)
        op, err_code = struct.unpack("!HH", resp[:4])
        assert op == 5 and err_code == 2

        # Unsupported mode -> Error 4 (Illegal TFTP operation)
        pkt = struct.pack("!H", 1) + b"existing.txt\x00bogusmode\x00"
        s.sendto(pkt, ("127.0.0.1", port))
        resp, _ = s.recvfrom(1024)
        op, err_code = struct.unpack("!HH", resp[:4])
        assert op == 5 and err_code == 4

        # Invalid opcode on listening port -> Error 4
        s.sendto(struct.pack("!HH", 4, 0), ("127.0.0.1", port))
        resp, _ = s.recvfrom(1024)
        op, err_code = struct.unpack("!HH", resp[:4])
        assert op == 5 and err_code == 4

    # 3. Unknown TID handling during an active transfer
    big_file = os.path.join(server_dir, "tid_test.bin")
    with open(big_file, "wb") as f:
        f.write(b"B" * 1200)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as legit, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rogue:
        legit.settimeout(2.0)
        rogue.settimeout(2.0)
        legit.sendto(struct.pack("!H", 1) + b"tid_test.bin\x00octet\x00", ("127.0.0.1", port))
        pkt1, child_peer = legit.recvfrom(1024)
        assert struct.unpack("!HH", pkt1[:4]) == (3, 1)

        # Rogue socket sends ACK(1) to the child's TID -> should get Error 5 (Unknown TID)
        rogue.sendto(struct.pack("!HH", 4, 1), child_peer)
        rogue_resp, _ = rogue.recvfrom(1024)
        r_op, r_code = struct.unpack("!HH", rogue_resp[:4])
        assert r_op == 5 and r_code == 5, f"Expected Unknown TID (5), got op={r_op}, code={r_code}"

        # Legitimate transfer still finishes cleanly!
        received = bytearray(pkt1[4:])
        legit.sendto(struct.pack("!HH", 4, 1), child_peer)
        for expected_blk in (2, 3):
            pkt, p2 = legit.recvfrom(1024)
            assert p2 == child_peer
            assert struct.unpack("!HH", pkt[:4]) == (3, expected_blk)
            received.extend(pkt[4:])
            legit.sendto(struct.pack("!HH", 4, expected_blk), child_peer)
        assert bytes(received) == b"B" * 1200

    print("  [PASS] test_error_handling_and_security")


def test_overwrite_flag_and_cli_autoconnect(tmp_root: str):
    print("  [RUN ] test_overwrite_flag_and_cli_autoconnect")
    srv_dir = os.path.join(tmp_root, "srv_ow")
    cli_dir = os.path.join(tmp_root, "cli_ow")
    os.makedirs(srv_dir, exist_ok=True)
    os.makedirs(cli_dir, exist_ok=True)

    with open(os.path.join(srv_dir, "cfg.txt"), "wb") as f:
        f.write(b"v1\n")
    with open(os.path.join(cli_dir, "cfg.txt"), "wb") as f:
        f.write(b"v2 updated\n")

    port = find_free_udp_port()
    proc = start_server(srv_dir, port, tid_start=26000, overwrite=True)
    try:
        # Auto-connect via CLI positional arguments (like PDF Fig 5.4)
        res = run_client("put cfg.txt\nbye\n", cwd=cli_dir, extra_args=["127.0.0.1", str(port)])
        assert res.returncode == 0
        assert "Connected to server 127.0.0.1" in res.stdout
        assert "File transfer successful" in res.stdout
        with open(os.path.join(srv_dir, "cfg.txt"), "rb") as f:
            assert f.read() == b"v2 updated\n"
    finally:
        stop_server(proc)
    print("  [PASS] test_overwrite_flag_and_cli_autoconnect")


def test_concurrent_transfers(server_dir: str, tmp_root: str, port: int):
    print("  [RUN ] test_concurrent_transfers")
    # Prepare 6 shared files on server
    for i in range(6):
        with open(os.path.join(server_dir, f"shared_{i}.bin"), "wb") as f:
            f.write(os.urandom(12 * 1024 + i * 111))

    def worker(idx: int):
        wdir = os.path.join(tmp_root, f"worker_{idx}")
        os.makedirs(wdir, exist_ok=True)
        up_name = f"upload_{idx}.bin"
        up_path = os.path.join(wdir, up_name)
        with open(up_path, "wb") as f:
            f.write(os.urandom(10 * 1024 + idx * 73))

        cmds = (
            f"connect 127.0.0.1 {port}\n"
            "mode octet\n"
            f"put {up_name}\n"
            f"get shared_{idx}.bin dl_{idx}.bin\n"
            "bye\n"
        )
        res = run_client(cmds, cwd=wdir)
        assert res.returncode == 0, res.stdout
        assert "ERROR:" not in res.stdout, res.stdout
        assert sha256_file(up_path) == sha256_file(os.path.join(server_dir, up_name))
        assert sha256_file(os.path.join(server_dir, f"shared_{idx}.bin")) == \
               sha256_file(os.path.join(wdir, f"dl_{idx}.bin"))

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(worker, i) for i in range(6)]
        for fut in futures:
            fut.result()

    print("  [PASS] test_concurrent_transfers")


def test_packet_loss_retransmission(server_dir: str, client_dir: str, server_port: int):
    print("  [RUN ] test_packet_loss_retransmission")
    src_path = os.path.join(server_dir, "lossy.bin")
    payload = os.urandom(512 * 6 + 123)  # 7 DATA blocks
    with open(src_path, "wb") as f:
        f.write(payload)

    # Start a tiny UDP fault-injection proxy that drops DATA block 2 once and ACK block 4 once
    proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    proxy_sock.bind(("127.0.0.1", 0))
    proxy_port = proxy_sock.getsockname()[1]
    proxy_sock.settimeout(0.1)

    stop_event = threading.Event()
    dropped = {"data2": False, "ack4": False}

    def proxy_loop():
        client_addr = None
        server_tid_addr = None
        while not stop_event.is_set():
            try:
                data, addr = proxy_sock.recvfrom(2048)
            except socket.timeout:
                continue
            op = struct.unpack("!H", data[:2])[0]
            if client_addr is None or addr == client_addr:
                client_addr = addr
                if op == 1:  # RRQ -> forward to server main port
                    proxy_sock.sendto(data, ("127.0.0.1", server_port))
                elif op == 4:  # ACK -> forward to server child TID
                    blk = struct.unpack("!H", data[2:4])[0]
                    if blk == 4 and not dropped["ack4"]:
                        dropped["ack4"] = True
                        continue  # Simulate lost ACK(4)
                    if server_tid_addr:
                        proxy_sock.sendto(data, server_tid_addr)
            else:
                # Packet from server child TID -> forward to client
                server_tid_addr = addr
                if op == 3:
                    blk = struct.unpack("!H", data[2:4])[0]
                    if blk == 2 and not dropped["data2"]:
                        dropped["data2"] = True
                        continue  # Simulate lost DATA(2)
                if client_addr:
                    proxy_sock.sendto(data, client_addr)

    t = threading.Thread(target=proxy_loop, daemon=True)
    t.start()
    try:
        cmds = (
            f"connect 127.0.0.1 {proxy_port}\n"
            "mode octet\n"
            "get lossy.bin lossy_recovered.bin\n"
            "bye\n"
        )
        res = run_client(cmds, cwd=client_dir, extra_args=["-T", "250", "-r", "5"])
        assert res.returncode == 0
        assert "File receive successful" in res.stdout, res.stdout
        assert dropped["data2"] and dropped["ack4"], f"Faults did not trigger: {dropped}"
        assert sha256_file(src_path) == sha256_file(os.path.join(client_dir, "lossy_recovered.bin"))
    finally:
        stop_event.set()
        t.join(timeout=2)
        proxy_sock.close()

    print("  [PASS] test_packet_loss_retransmission")


def main():
    assert os.path.exists(SERVER_BIN), f"Missing {SERVER_BIN}; run 'make' first"
    assert os.path.exists(CLIENT_BIN), f"Missing {CLIENT_BIN}; run 'make' first"

    print("Running TFTP End-to-End Integration Tests...")
    tmp_root = tempfile.mkdtemp(prefix="tftp_integ_")
    server_dir = os.path.join(tmp_root, "server")
    client_dir = os.path.join(tmp_root, "client")
    os.makedirs(server_dir)
    os.makedirs(client_dir)

    port = find_free_udp_port()
    server_proc = start_server(server_dir, port, tid_start=25000, overwrite=False, timeout_ms=250)

    try:
        test_octet_transfers_and_edge_sizes(server_dir, client_dir, port)
        test_netascii_mode_and_wire_crlf(server_dir, client_dir, port)
        test_error_handling_and_security(server_dir, client_dir, port)
        test_overwrite_flag_and_cli_autoconnect(tmp_root)
        test_concurrent_transfers(server_dir, tmp_root, port)
        test_packet_loss_retransmission(server_dir, client_dir, port)
    finally:
        stop_server(server_proc)
        shutil.rmtree(tmp_root, ignore_errors=True)

    print("All integration tests passed!")


if __name__ == "__main__":
    main()
