# AI Log

## Week 12
- Used Claude to draft the poll-based chat program (chat.c) using the class wire format (RBSC frames, HELLO/MESSAGE/BYE).
- Tested two and three instances locally, plus bad magic, oversized length, unknown type and split frames.
- To do: read through read_peer and process_buffer so I can explain them in my own words.

## Week 12 (update)
- Added UDP broadcast discovery, group chat (each program connects to every other), ChaCha20 encryption with a shared passphrase (CHAT_KEY), and file sending (/sendfile) with Claude's help.
- Tested three instances locally: group messages reach everyone, a 100000-byte file arrived identical (cmp), and the captured handshake shows no readable names or text.
