# Security guide: how hard it is to break, and how to notice a breach

**Short version:** nobody is likely to break the encryption. They would steal a key instead. So protect the key files, watch `security.log`, and replace keys on a schedule, because some key theft leaves no trace.

- [How hard is it to break?](#how-hard-is-it-to-break)
- [Attack surface](#attack-surface)
- [What the server records](#what-the-server-records)
- [What to put in place](#what-to-put-in-place)
- [What monitoring cannot see](#what-monitoring-cannot-see)
- [If something goes wrong](#if-something-goes-wrong)
- [Checklist](#checklist)

## How hard is it to break?

| Target | Difficulty without a key | Why |
|---|---|---|
| Offset and filler | Trivial | Shown by frame sizes in one connection |
| Bit rotation | Weak | Only 7 choices per byte; the same for all devices |
| Device name | Easy to narrow down | Hidden only by the rotation |
| **Message text** | **Not feasible** | ChaCha20 with a 256-bit key |
| **Changing or faking a message** | **Not feasible** | 128-bit tag; one failed try ends the connection |
| **Replaying a recording** | **Not feasible** | Each connection has new keys |
| Message length, `ON` or `OFF`, text or ping | Hidden | Every client frame after the login is the same size |

**The numbers.** A 256-bit key has about 10^77 possibilities. At a billion billion guesses per second, trying them all would take over 10^51 years. More recorded traffic does not help. Known quantum methods would still leave a search of roughly 2^128 steps.

**What is needed to read messages:** the device's key, the shift key (in the same file), and a recording from the start of the connection. With those it takes milliseconds. `go run ./cmd/mitm -know key` demonstrates it.

**Limits of this claim.** The cipher is a well-studied standard. The protocol around it is custom and has not been independently reviewed, so a design or coding mistake is more likely than a broken cipher.

## Attack surface

Risk is a judgement for a typical small setup. Adjust it for yours.

| # | Where | What an attacker could do | Risk | Protection in the code | You must add |
|---|---|---|---|---|---|
| 1 | `keys/server.json` | Read and fake traffic for **every** device, and pose as the server | **High** | Private file permissions, refuses a file others can read | Restricted account, disk encryption, file auditing |
| 2 | Backups, email, chat, cloud folders holding key files | Same as 1, or one device | **High** | `.gitignore` | Encrypt backups; never send keys by chat or email |
| 3 | Stolen or borrowed Arduino | Read its key from the chip; decrypt that device's past and future traffic | **High** if others can touch it | One key per device, quick revocation | Locked case, ESP32 flash encryption and secure boot |
| 4 | Server or client computer | Read plain text messages and keys | **High** | None possible in this program | Updates, few accounts, SSH keys, firewall |
| 5 | `server.log` | Read decoded messages | Medium | Private permissions, `-log-content=false` | Turn text logging off if messages are sensitive |
| 6 | Open port | Flood it so real devices can't connect | Medium | Login limit of 10 s, `-max-conns` | Firewall or VPN; allow only known addresses |
| 7 | Bug in this code | Unknown | Medium | Tests, fuzzing of the frame reader | Updates, outside review for serious use |
| 8 | Network eavesdropper | Timing, addresses, frame count, device name guess | Low | Encryption, padding | VPN if timing itself is sensitive |
| 9 | Network attacker in the middle | Block or delay messages; cannot read or change them | Low | Authentication, confirmations | Alert when a device goes quiet |
| 10 | Arduino boot counter reset | Old recordings might be accepted again | Low | Example stops if it cannot save the count | Don't erase flash and reuse the same key |
| 11 | Tampered software or libraries | Anything | Low | Go dependency included and checksum-listed | Get code from a trusted copy; run `go mod verify` |

**Still visible to a watcher:** the number of frames. A text over 128 bytes uses more than one, so very long messages still show their approximate length. Regular timing also stands out: a client typing nothing pings once a minute.

## What the server records

The server writes `security.log` (change it with `-security-log`), one JSON object per line. Message text and keys are never written to it.

| `msg` | Level | Meaning | What to do |
|---|---|---|---|
| `server_started`, `server_stopped` | INFO | Includes the key file fingerprint | Unexpected restart: investigate |
| `login` | INFO | A device proved its key | Look for odd hours and addresses |
| `login_failed` / `wrong_key` | WARN | Known name, but no valid key | One: probably an old key file. Many: an attack or a replay |
| `login_failed` / `unknown_device` | WARN | Has the layout settings, but not a listed name | Revoked device, or someone with an old file |
| `login_failed` / `bad_protocol` | WARN | Not our protocol | Port scan, or mismatched files or versions |
| `duplicate_session` | WARN | One device connected twice at once | **Possible copied key.** Can also be a reconnect after a network drop |
| `address_changed` | WARN | Device came from a new IP address | **Possible copied key**, or a normal address change. Remembered only until a restart |
| `keys_changed` | WARN | Someone edited `server.json`; lists the devices | **If it wasn't you, treat it as a breach** |
| `keys_unreadable` | ERROR | Key file missing, damaged or badly protected | Nobody can log in until fixed |
| `revoked_disconnected` | WARN | A revoked device was cut off | Expected after `-remove` or `-replace` |
| `tampering` | ERROR | A frame failed its check after login | Someone altering traffic, or a faulty device |
| `too_many_connections` | WARN | Limit reached | Flood, or raise `-max-conns` |
| `message_not_stored` | ERROR | The log could not be written | Check disk space |

A wrong key can also appear as `wrong_key` with `EOF`, because an honest client notices the mismatch first and hangs up.

## What to put in place

### 1. Watch the security log

See problems live:

```sh
tail -F security.log | grep --line-buffered -E '"level":"(WARN|ERROR)"'
```

Count failed logins by reason:

```sh
grep login_failed security.log | grep -o '"reason":"[a-z_]*"' | sort | uniq -c
```

**Alert a person immediately for:** `keys_changed` you didn't make, `duplicate_session`, `tampering`, `keys_unreadable`, or more than about 10 `wrong_key` events in an hour. Review the rest weekly.

**Copy the log to another machine as it is written** (syslog, Grafana Loki, a cloud log service). Someone who controls the server can delete local logs. A flood of junk connections can also push old events out, because only `-log-keep` old files are kept.

### 2. Check the key file fingerprint

```sh
go run ./cmd/keygen -list
```

This prints the device names and a fingerprint. Write the fingerprint down, somewhere other than the server, after each change you make. A different value later means that someone changed the keys. The server only notices changes *while it runs*, so compare after every restart too.

### 3. Record who opens the key files

The program cannot see a file being copied; the operating system can. On Linux with `auditd` (change the path to yours):

```sh
sudo auditctl -a always,exit -F dir=/opt/bitshift/keys -F perm=rwa -F key=bitshift-keys
sudo ausearch -k bitshift-keys -i        # who touched them
```

Put the rule in `/etc/audit/rules.d/` to keep it after a reboot. The server itself reads `server.json` every 5 seconds, so filter out its account and look for anyone else. On Windows, turn on "Audit object access" for the folder.

### 4. Set a trap (decoy key)

Make a device that nothing uses, with a tempting name:

```sh
go run ./cmd/keygen admin-backup
```

Leave its file beside the real ones and in backups. **Any `login` or `login_failed` for `admin-backup` means that someone copied your keys.** It costs nothing and has almost no false alarms.

### 5. Watch for silence

An attacker can block a device without touching the server. Alert when a device that normally reports has sent nothing for longer than usual.

### 6. Harden the server

- Run it under its own account with no login shell. Only that account should read `keys/`.
- Use a firewall that allows only known addresses, or put it behind a VPN such as WireGuard. Don't expose it to the internet directly.
- Use SSH keys rather than passwords, install updates automatically, and turn on disk encryption.
- Track logins to the computer itself (`last`, `journalctl -u ssh`) and send those logs off the machine too.
- Make keys on a trusted computer, and delete `keys/<device>.json` and `.h` from it once they are delivered.

Starting point for systemd (adjust names and paths; not tested on your system):

```ini
[Service]
User=bitshift
WorkingDirectory=/opt/bitshift
ExecStart=/opt/bitshift/server -addr :9000 -log logs/server.log -security-log logs/security.log -log-content=false
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/opt/bitshift/logs
```

### 7. Replace keys on a schedule

Every 6 to 12 months is a sensible start; also when a person with access leaves. This limits the damage from theft you never noticed.

```sh
go run ./cmd/keygen -replace pump
```

The old key stops working within 5 seconds, so have the device ready to update.

## What monitoring cannot see

- **Someone quietly decrypting recordings with a stolen key.** They never contact the server, so nothing is logged. Only file auditing, the decoy, and regular replacement help.
- **A key read from an Arduino's chip**, until it is used.
- **Anything on a server the attacker controls**, since they can stop or edit the logs. Off-machine copies are the defence.

Old recordings stay readable to anyone who gets the key later (there is no "forward secrecy"). Fixing that needs a key exchange such as X25519 added to the login, or TLS.

## If something goes wrong

**Save the evidence first:** copy `security.log*`, `server.log*` and the audit log to another machine. Then:

| What happened | Do this |
|---|---|
| **One device lost or its key leaked** | `keygen -remove NAME`. It is cut off within 5 seconds. Assume all its past messages can be read. |
| **`server.json` leaked, or keys changed by someone else** | Stop the server. Move the whole `keys/` folder away. Make new keys for **every** device and deliver them by a safe route. Assume all past messages can be read and that someone could pose as the server. |
| **Server computer broken into** | Take it off the network. Rebuild it from a clean install rather than cleaning it, then do the step above. |
| **`duplicate_session` or `address_changed`** | Check with the device's owner. If it can't be explained, `keygen -replace NAME`. |
| **`tampering`** | Check the device and cable first, then the network path. The altered data was not accepted. |
| **Flood of failed logins** | Block the addresses at the firewall. Guessing cannot succeed, but it can crowd out real devices. |

Afterwards, work out how it happened from the saved logs, look for the same device or address elsewhere, and check whether you must tell anyone affected.

## Checklist

- [ ] Server runs under its own account; only it can read `keys/`
- [ ] Firewall or VPN in front of the port
- [ ] `security.log` copied to another machine
- [ ] Alerts for `keys_changed`, `duplicate_session`, `tampering`, `keys_unreadable`
- [ ] Fingerprint written down off the server
- [ ] File auditing on `keys/`
- [ ] Decoy device created, with an alert on its name
- [ ] Backups encrypted
- [ ] `-log-content=false` if messages are sensitive
- [ ] Date set for the next key replacement
- [ ] Practised revoking and replacing one device
