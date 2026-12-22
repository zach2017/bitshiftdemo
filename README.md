# Bit-shift stream: Go client and server, Arduino receiver

The client sends messages that are encrypted, then bit-rotated and hidden among random filler using a shared offset. The server checks and decrypts them, writes them to the console and a log file, and confirms each one.

There are two layers:

| Layer | What it does | Gives real security? |
|---|---|---|
| **Outer:** bit rotation + random filler at a shared offset | Your original design. Makes the traffic look like noise. | No |
| **Inner:** ChaCha20-Poly1305 with a key per device | Hides the content and rejects changed, replayed or fake data | **Yes** |

The second layer exists because the first can be broken from captured traffic alone. Version 1 included a working attack.

**See [SECURITY.md](SECURITY.md)** for how hard it is to break, the full attack surface, monitoring, and what to do after a breach.

> Version 3 (padding added) cannot talk to older versions. Update the server, clients and Arduinos together. Keys from version 2 still work. This design uses standard building blocks but has not been independently reviewed. For high-stakes use, choose TLS or get a review.

## Run it

Needs Go 1.25 or later (Go 1.21+ normally downloads it by itself). The one dependency is included in `vendor/`.

```sh
go run ./cmd/keygen device1      # once: creates the keys/ folder
go run ./cmd/server              # terminal 1
go run ./cmd/client "hello"      # terminal 2, prints "confirmed"
go run ./cmd/client              # or type messages line by line
```

`keygen` makes three files. **They are secrets:** move them by USB stick or another safe route, not by chat or email.

| File | Goes to |
|---|---|
| `keys/server.json` | the server only (it holds every device's key) |
| `keys/device1.json` | that Go client |
| `keys/device1.h` | that Arduino, as `keys.h` |

Manage devices, with no server restart needed:

```sh
go run ./cmd/keygen pump             # add a device
go run ./cmd/keygen -replace pump    # new key (then update the device)
go run ./cmd/keygen -remove pump     # revoke a lost device
go run ./cmd/keygen -list            # show devices and the key file fingerprint
```

A device that is removed or replaced is disconnected within 5 seconds.

| Program | Option | Default | Meaning |
|---|---|---|---|
| server | `-addr` | `127.0.0.1:9000` | Use `:9000` to accept other machines |
| server | `-keys` | `keys/server.json` | Key file |
| server | `-log` | `server.log` | Log file |
| server | `-security-log` | `security.log` | Logins, refusals and key changes, as JSON |
| server | `-log-mb`, `-log-keep` | `10`, `5` | Start a new file at this size; keep this many old ones |
| server | `-log-content` | `true` | `false` prints and logs only message lengths |
| server | `-max-conns` | `100` | Most connections at once |
| server | `-idle` | `5m` | Drop a silent device (clients ping every minute) |
| client | `-addr` | `127.0.0.1:9000` | Receiver address |
| client | `-keys` | `keys/device1.json` | Key file |

Tests: `go test ./...`

## Gotchas from earlier versions, and what fixed them

| Problem | Fix | Status |
|---|---|---|
| Exact text length was visible (`ON` or `OFF`) | Every client frame after login is padded to one size | Fixed, tested |
| A revoked device stayed connected | The server checks its key file every 5 seconds | Fixed, tested |
| No record of break-in attempts | `security.log` | Fixed, tested |
| Traffic could be read without the key | ChaCha20-Poly1305 encryption | Fixed, tested with the original attack |
| Different keys were interchangeable (`c` and `x`) | Random 256-bit keys where every bit counts | Fixed, all 256 bits tested |
| Messages could be changed | 128-bit authentication tag | Fixed, tested |
| Messages could be replayed | Fresh keys per connection, plus a frame counter | Fixed, tested |
| Fake client or server | Both prove they hold the key before any message is sent | Fixed, tested |
| A wrong key passed 1 time in 65,536 | The tag replaces the CRC | Fixed |
| Mismatched settings showed nothing | The client checks them at connection, within about 10 seconds | Fixed, tested |
| No reply to the client | Each message is confirmed after it is written to the log file | Fixed, tested |
| Long lines and emoji were split; blank lines skipped | Pieces are rejoined, up to 64 KB; blank lines are sent | Fixed, tested |
| Log grew forever | Size limit with old files removed | Fixed, tested |
| Log holds plain text | `-log-content=false`; private file permissions | Your choice |
| No login or connection limit | Known devices only, 10-second login limit, `-max-conns` | Fixed |
| Key in shell history or source control | Key files, `.gitignore`, refusal to use a file others can read | Fixed (no permission check on Windows) |
| One stolen device exposed all | A key per device; revoke with `-remove` | Limited, see below |
| Arduino: poor random numbers | Security uses a saved boot counter, not `random()` | Fixed |
| Arduino: small memory and serial buffer | Pieces of 128 bytes, decoded byte by byte | Fixed: 603 of 2,048 bytes of static RAM on an Uno |
| Arduino: 16-bit `int` surprises | Explicit sizes and casts | Fixed, compiles for the Uno |
| Arduino: lost serial bytes | Detected; the session fails instead of giving bad data | Limited, see below |

## What code cannot fully fix

- **A key can be read out of a stolen device.** That exposes that device's messages, *including old recordings of them*, but no other device's. Revoke it with `-remove`. On an ESP32, turn on flash encryption and secure boot; on other boards, consider a secure chip such as the ATECC608.
- **The server's key file opens everything.** Protect that computer and its backups.
- **"NOT confirmed" means unknown, not lost.** If the connection drops at the wrong moment, the message may have been stored. Sending it again could store it twice. For commands, prefer "set relay ON" over "toggle relay", or include your own message number.
- **Traffic patterns still show.** A watcher can see when messages are sent, how many frames are used (one per 128 bytes of text), and that this protocol is in use. The offset can be worked out from a single connection, and the device name can be mostly guessed. Run the proxy below to see this.
- **Anyone who can reach the port can use up connections.** Use a firewall, and don't expose it to the internet unnecessarily.
- **Lost bytes end the session.** On TCP this does not happen. Over plain Serial, reconnect and resend.

## See it for yourself: man-in-the-middle proxy

`cmd/mitm` sits between the client and server. It passes every TCP byte on unchanged, and shows the raw bytes and bits along with what can be worked out from them. The client and server need no changes; just point the client at the proxy. Use it only on your own traffic.

```
client  -->  mitm :9001  -->  server :9000
```

```sh
go run ./cmd/server                                        # terminal 1
go run ./cmd/mitm                                          # terminal 2
go run ./cmd/client -addr 127.0.0.1:9001 "relay=ON"        # terminal 3
```

Use `-know` to choose what the attacker already has:

| What the proxy can see | `nothing` | `layout` | `key` |
|---|---|---|---|
| Who has it | anyone on the network | owner of any one of your devices | someone who stole *this* device's key |
| Addresses, timing, sizes | Yes | Yes | Yes |
| Offset | Yes, from sizes alone | Yes | Yes |
| Number of frames | Yes | Yes | Yes |
| Length of a text (up to 128 bytes) | No | No | Yes |
| Device name | Length, and a few options per letter | Yes | Yes |
| **Message text** | **No** | **No** | **Yes** |
| Device key | No | No | Already has it |

For `layout` and `key`, the settings come from `-keys` (default `keys/device1.json`). With `layout`, only the shift key is used, and the file can be another device's.

How the offset gives itself away: the server's first body is always 32 bytes, so its frame is `1 + 33 x (offset + 1)` bytes. A 133-byte reply means offset 3. This is why the filler is not counted as security.

| Option | Default | Meaning |
|---|---|---|
| `-listen` | `127.0.0.1:9001` | Address the client connects to |
| `-server` | `127.0.0.1:9000` | The real server |
| `-know` | `nothing` | `nothing`, `layout` or `key` |
| `-keys` | `keys/device1.json` | Key file for `layout` and `key` |
| `-full` | off | Show all raw bytes instead of the first 32 of each chunk |

It works at the TCP level, so it shows the data inside the connection, not the IP and TCP headers (use Wireshark for those). The server's log shows the proxy's address instead of the client's.

## Pros and cons

**Pros:** strong standard encryption; confirmed delivery; per-device keys that can be revoked; small enough for an Uno; keeps your bit-shift and offset idea.

**Cons:** more code than version 1; the outer layer uses about 4 times the bandwidth at offset 3 and adds no real security; with padding, even a 1-byte message sends 589 bytes at offset 3; one confirmation per 128 bytes makes large messages slow on slow links; keys must be delivered by hand.

## Arduino

`arduino/BitshiftReceiver/` holds the receiver, `BitshiftReceiver.h`, and an ESP32 WiFi example. The Arduino takes the server's place: your app connects to it and sends messages, which it decrypts and confirms.

1. In the Arduino IDE, install the **Crypto** library by Rhys Weatherley.
2. Copy `keys/device1.h` into `arduino/BitshiftReceiver/` as `keys.h`.
3. Set your WiFi details in `BitshiftReceiver.ino` and upload. The serial monitor (115200) prints the board's address.
4. `go run ./cmd/client -addr BOARD_ADDRESS:9000 "hello board"`

Things to know:

- **Tested so far:** the receiver code ran on a PC against the real Go client, and it compiles for an Uno. The ESP32 example has not been compiled, and nothing has run on a physical board.
- **The boot count must go up at every start.** The example saves it in flash. On an Uno, save it in EEPROM. If it repeats, old recordings might be accepted again.
- **An Uno has no network.** Pass any Arduino `Stream` to `poll()`, such as an Ethernet shield's client. The Go client speaks only TCP, so a USB serial link needs a small bridge program.
- One sender can connect at a time.

## How it works

**Frame (outer layer).** With offset 3:

```
0xB5 | R R R D | R R R D | R R R D | ...
```

`R` is random and `D` is real. The real bytes are a length (1) and a body (1-146). Real byte `i` is rotated left by `1 + shift_key[i % len] % 7` bits. The offset and shift key are the same for all devices, because the receiver must read the first frame before it knows who sent it.

**Connection.** `KDF(label)` means HMAC-SHA256 with the device key over `label + hello + server random`.

| Step | From | Body |
|---|---|---|
| 1. hello | client | version (1 byte, value 2), name length (1), name, client random (16) |
| 2. proof | server | server random (16), first 16 bytes of `KDF("srv")` |
| 3. proof | client | an encrypted ping |
| 4. | server | an encrypted confirmation |

**Messages.** Each client body is `type (1) + text length (1) + text (0-128) + zeros`, always 130 bytes before encryption. A confirmation is only the type byte. Both are encrypted with ChaCha20-Poly1305. The client's key is `KDF("c2s")` and the server's is `KDF("s2c")`. The 12-byte nonce is a frame counter starting at 0, high byte first. Types: 0 = last piece, 1 = more follows, 2 = ping, 3 = confirmation. Every frame from the client gets one confirmation. Any error closes the connection.
