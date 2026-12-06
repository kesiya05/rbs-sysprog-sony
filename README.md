# Peer-to-peer chat in C (System Programming, Fall 2026)

Two or more copies of the program find each other, then talk directly over TCP.
No server is involved in chatting.

## Build and run
    make
    ./chat <username> <tcp_port>          # e.g. ./chat Kesiya 5000
    export CHAT_KEY=<passphrase>          # same on every program = encryption on

Commands: `/who` list discovered users, `/connect <name>` or `/connect <host> <port>`,
`/sendfile <path>`, `/peers`, `/quit`. Anything else you type is sent to everyone connected.

## How users find each other (discovery)
Every 2 seconds each program sends one UDP broadcast datagram to port 45454:
`CHAT1 <name> <tcp_port> <id>`. Every program listens on that port, ignores its own
`id`, and remembers the others (name, IP taken from the datagram, TCP port).
Across different networks broadcast cannot work, so use `/connect <ip> <port>`.

## Architecture (single process, single thread, one poll loop)
`poll()` waits on: the keyboard, the TCP listening socket, the UDP discovery socket, and
one socket per connected peer. Whatever is ready is handled; nothing blocks.

| Part | Function(s) |
|---|---|
| Frame encode | `send_frame`, `send_peer` (encrypts the payload when a key is set) |
| Frame decode | `process_buffer` (incremental, handles half-received frames) |
| Peers | `add_peer`, `remove_peer` (frees the peer), `read_peer` |
| Discovery | `udp_setup`, `announce`, `read_udp` |
| Keyboard | `handle_stdin` |

## Message frame (big endian)
    0  4  magic "RBSC"      4  1  version = 1     5  1  type
    6  2  reserved = 0      8  4  payload_len     12 payload
Types: 0x10 HELLO (username), 0x11 MESSAGE (text), 0x12 BYE,
0x40 key exchange, 0x41/0x42/0x43 file begin/data/end. Unknown types are ignored.
Header checks: wrong magic, wrong version or payload_len > 65536 closes the connection
before anything is allocated or read.

## How one message travels
1. User types a line; `handle_stdin` reads it.
2. For each connected peer, `send_peer` encrypts the text (if CHAT_KEY is set) and
   `send_frame` writes the 12-byte header and the payload to that peer's TCP socket.
3. On the other machine `poll` reports the socket readable; `read_peer` appends the bytes
   to that peer's buffer; `process_buffer` checks the header, waits for the full payload,
   decrypts it, and prints `[name] text`.

## Extra features
- Group chat: each program holds a TCP connection to every other one; a message is sent on all of them.
- Encryption: ChaCha20 stream cipher, one keystream per direction, random 12-byte nonce
  sent in a key-exchange frame; the key comes from a shared passphrase. Peers without the
  key are refused. (Learning-level design: no authentication of messages.)
- Files: `/sendfile` sends begin, data chunks of 8 KB, end. Received as `received_<name>`.

## Development order
1. Frame encode/decode and a two-terminal TCP chat.
2. poll loop for several peers (group chat).
3. UDP broadcast discovery.
4. Encryption, then file sending.
