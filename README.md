# Trivial File Transfer Protocol (TFTP) — RFC 1350

[![C11](https://img.shields.io/badge/language-C11-blue.svg)](https://en.cppreference.com/w/c/11)
[![RFC 1350](https://img.shields.io/badge/standard-RFC%201350-brightgreen.svg)](https://datatracker.ietf.org/doc/html/rfc1350)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20WSL-lightgrey.svg)](#prerequisites)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A concurrent, RFC 1350–compliant **Trivial File Transfer Protocol (TFTP)** client and server implemented in C11 using POSIX UDP sockets, `fork()`-based worker processes, and stop-and-wait reliable delivery.

Designed from the Linux Internals TFTP specification ([`docs/tftp-protocol.pdf`](docs/tftp-protocol.pdf)) and hardened for real-world binary/text transfers, error recovery, and security.

---

## Features

- **RFC 1350 Wire Protocol**: Explicit big-endian serialization and validation for `RRQ`, `WRQ`, `DATA`, `ACK`, and `ERROR` packets (no struct-padding dependencies).
- **Concurrent `fork()` Server with Dynamic TIDs**: Listens on a main UDP port (default `6969`), forks an isolated child process per request, and binds each transfer to a unique Transfer ID (TID) port starting at `20000` with `SIGCHLD` zombie reaping.
- **Stop-and-Wait ARQ & Fault Recovery**: `poll()`-based monotonic deadlines, configurable timeouts and retransmission limits, duplicate `DATA` re-acknowledgment, unknown-TID rejection (`Error 5`), and RFC 1123 Sorcerer's Apprentice mitigation.
- **Transfer Modes**:
  - `octet` — raw 8-bit binary transfer for any file type and size (including 0-byte files and exact 512-byte multiples with zero-length terminators).
  - `netascii` — stateful RFC 1350 ASCII encoding/decoding (`LF ↔ CRLF`, `CR ↔ CR+NUL`), safe across 512-byte block boundaries.
  - Obsolete `mail` mode is explicitly rejected per RFC 1350.
- **Security & Robustness**:
  - Server root-directory sandboxing (`-d <dir>`) blocking `..` path traversal, absolute paths, and symlink escapes with `Access violation` (`Error 2`).
  - Atomic file creation (`O_CREAT | O_EXCL`) rejecting overwrites with `File already exists` (`Error 6`) unless `--overwrite` is enabled.
  - Lazy local file creation on client `get` so failed downloads never leave stray 0-byte files.
- **Interactive Client CLI**: Supports direct command-line auto-connect (`./bin/tftp_client 127.0.0.1`), `connect`, `get`, `put`, `mode`, `status`, `help`, and `bye`/`quit`/`exit`.
- **Automated Verification**: C unit tests + Python end-to-end integration tests covering binary/text modes, edge sizes, concurrency, security, and live UDP packet-loss recovery, plus GitHub Actions CI (`gcc` & `clang` with ASan/UBSan).

---

## Protocol Handshake & TID Flow

```mermaid
sequenceDiagram
    participant Client as TFTP Client (ephemeral TID)
    participant Main as TFTP Server (:6969)
    participant Worker as Forked Worker (:20000+)

    Note over Client,Worker: Read Request (GET)
    Client->>Main: RRQ [filename, mode]
    Main-->>Worker: fork() & bind TID port 20000
    Worker->>Client: DATA [Block 1, 512 bytes]
    Client->>Worker: ACK [Block 1]
    Worker->>Client: DATA [Block N, < 512 bytes]
    Client->>Worker: ACK [Block N]

    Note over Client,Worker: Write Request (PUT)
    Client->>Main: WRQ [filename, mode]
    Main-->>Worker: fork() & bind TID port 20001
    Worker->>Client: ACK [Block 0]
    Client->>Worker: DATA [Block 1, 512 bytes]
    Worker->>Client: ACK [Block 1]
    Client->>Worker: DATA [Block N, < 512 bytes]
    Worker->>Client: ACK [Block N]
```

---

## Project Structure

```text
.
├── .github/workflows/ci.yml   # GitHub Actions CI (gcc & clang + ASan/UBSan)
├── docs/
│   └── tftp-protocol.pdf      # Requirements & Design Document
├── include/
│   ├── tftp.h                 # Core protocol constants, codecs & transfer engine API
│   ├── tftp_client.h          # Client session state & CLI prototypes
│   └── tftp_server.h          # Server configuration & worker prototypes
├── src/
│   ├── tftp.c                 # Wire packing/parsing, netascii/octet codecs, ARQ engine
│   ├── tftp_client.c          # Interactive CLI client
│   └── tftp_server.c          # Concurrent fork-based UDP server
├── tests/
│   ├── test_protocol.c        # C unit tests (packets, codecs, path sandboxing)
│   └── test_integration.py    # End-to-end tests (binary, netascii, errors, loss, concurrency)
├── .gitattributes
├── .gitignore
├── LICENSE
├── Makefile
└── README.md
```

---

## Prerequisites

- Linux or Windows Subsystem for Linux (WSL2)
- `gcc` or `clang` (C11 support)
- `make`
- `python3` (for running the integration test suite)

---

## Quick Start

### 1. Build

```bash
make
```

This builds strict-warning (`-Wall -Wextra -Werror -Wpedantic`) binaries into `bin/`:
- `bin/tftp_server`
- `bin/tftp_client`

### 2. Start the Server

```bash
mkdir -p tftpboot
./bin/tftp_server -d ./tftpboot -p 6969
```

To run quietly in the background:

```bash
./bin/tftp_server -d ./tftpboot -p 6969 -q &
```

> **Note:** Binding standard TFTP port `69` requires elevated privileges (`sudo ./bin/tftp_server -p 69 -d /var/lib/tftpboot`). Port `6969` is used by default for non-root usage.

### 3. Run the Client

```bash
# Start interactive shell
./bin/tftp_client

# Or connect immediately on launch
./bin/tftp_client 127.0.0.1 6969
```

#### Example Session

```text
$ ./bin/tftp_client
Type help to get supported features
tftp> connect 127.0.0.1 6969
INFO: Connected to server 127.0.0.1:6969
tftp> mode octet
INFO: Transfer Mode set to octet
tftp> put README.md
INFO: File: README.md
INFO: Transfer Mode: octet
#########
INFO: File transfer successful (4312 bytes in 9 block(s))
tftp> get README.md downloaded_README.md
INFO: File: README.md
INFO: Transfer Mode: octet
#########
INFO: File receive successful (4312 bytes in 9 block(s))
tftp> bye
INFO: Disconnected from 127.0.0.1:6969
```

---

## CLI Reference

### Server Options (`bin/tftp_server`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-p, --port <port>` | `6969` | UDP listening port for incoming RRQ/WRQ packets |
| `-d, --dir <path>` | `.` | Sandboxed root directory for serving and storing files |
| `-t, --tid-start <port>` | `20000` | Starting port number for forked per-transfer TID sockets |
| `-T, --timeout <ms>` | `5000` | Per-packet retransmission timeout in milliseconds |
| `-r, --retries <count>` | `5` | Maximum retransmission attempts before aborting |
| `-o, --overwrite` | disabled | Allow `WRQ` (`put`) to overwrite existing files |
| `-v, --verbose` | disabled | Print worker PID/TID details |
| `-q, --quiet` | disabled | Suppress stdout logging |
| `-h, --help` | — | Show usage information |

### Client Options (`bin/tftp_client`)

| Flag / Argument | Default | Description |
| :--- | :--- | :--- |
| `[server-ip [port]]` | — | Optional host and port to connect immediately on startup |
| `-m, --mode <mode>` | `netascii` | Initial transfer mode (`netascii` or `octet`) |
| `-T, --timeout <ms>` | `5000` | Per-packet timeout in milliseconds |
| `-r, --retries <count>` | `5` | Maximum retransmission attempts |
| `-h, --help` | — | Show usage information |

### Client Interactive Commands

| Command | Description |
| :--- | :--- |
| `connect <server-ip> [port]` | Configure target TFTP server IPv4 address (or `localhost`) and port (default `6969`) |
| `get <remote-file> [local-file]` | Download a file from the server (`RRQ`) |
| `put <local-file> [remote-file]` | Upload any file to the server (`WRQ`) |
| `mode [netascii \| octet]` | Display or switch transfer mode (`ascii`/`binary` aliases supported) |
| `status` | Display connection state, transfer mode, timeout, and retry settings |
| `help` | Show interactive command reference |
| `bye` / `quit` / `exit` | Disconnect and exit the client |

---

## Running Tests

Run both the C unit tests and Python end-to-end integration tests:

```bash
make test
```

Individual targets:

```bash
make unit-test          # C protocol, codec, and path-sandboxing unit tests
make integration-test   # Full client-server tests (binary, netascii, errors, concurrency, packet loss)
make asan-test          # Rebuild with AddressSanitizer + UBSan and run full test suite
make clean              # Remove build/ and bin/ directories
```

---

## RFC 1350 Error Codes Supported

| Code | Meaning |
| :---: | :--- |
| `0` | Not defined, see error message |
| `1` | File not found |
| `2` | Access violation |
| `3` | Disk full or allocation exceeded |
| `4` | Illegal TFTP operation |
| `5` | Unknown transfer ID |
| `6` | File already exists |
| `7` | No such user |

---

## References

- [RFC 1350 — The TFTP Protocol (Revision 2)](https://datatracker.ietf.org/doc/html/rfc1350)
- [RFC 1123 Section 4.2.3.1 — TFTP Sorcerer's Apprentice Syndrome](https://datatracker.ietf.org/doc/html/rfc1123)
- [Project Requirements & Design Document](docs/tftp-protocol.pdf)

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
