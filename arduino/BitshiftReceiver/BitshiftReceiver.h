// Arduino receiver for the bitshift protocol. It decrypts messages sent by the
// Go client (or your app) and confirms each one.
//
// Needs the "Crypto" library by Rhys Weatherley (Arduino Library Manager).
// Works with any Stream: WiFiClient, EthernetClient, Serial...
#pragma once
#include <Arduino.h>
#include <Crypto.h>
#include <ChaChaPoly.h>
#include <SHA256.h>
#include <string.h>

class BitshiftReceiver {
public:
  // bootCount must be different at every power-up (keep it in EEPROM or flash).
  // It stops recorded sessions from being replayed after a restart.
  BitshiftReceiver(const char *device, const uint8_t key[32], const uint8_t *shiftKey,
                   uint8_t shiftKeyLen, uint8_t offset)
      : device_(device), key_(key), shiftKey_(shiftKey), shiftKeyLen_(shiftKeyLen), offset_(offset) {}

  void begin(uint32_t bootCount) { bootCount_ = bootCount; reset(); }

  // Call for each new connection.
  void reset() {
    state_ = WAIT_HELLO;
    inFrame_ = false;
    recvN_ = sendN_ = 0;
    textLen_ = 0;
    lastFrame_ = millis();
  }

  bool failed() const { return state_ == FAILED; }  // close the connection
  bool ready() const { return state_ == READY; }    // sender has proved its key

  // Call often from loop(). Returns true when text has arrived; use it before
  // the next call. Long messages come in pieces of up to 128 bytes: more() is
  // true on every piece except the last. Discard an unfinished message if the
  // connection ends.
  bool poll(Stream &io) {
    textLen_ = 0;
    if (state_ == FAILED) return false;
    unsigned long now = millis();
    if (now - lastFrame_ > (state_ == READY ? 300000UL : 10000UL)) return fail();
    if (inFrame_ && now - frameStart_ > 5000UL) return fail();  // bytes were lost
    while (io.available() > 0) {
      int c = io.read();
      if (c < 0) break;
      int r = feed((uint8_t)c);
      if (r < 0) return fail();
      if (r == 0) continue;
      lastFrame_ = millis();
      if (!handle(io)) return fail();
      if (gotText_) return true;
    }
    return false;
  }

  const uint8_t *text() const { return buf_ + 2; }
  uint8_t length() const { return textLen_; }
  bool more() const { return more_; }

private:
  enum { MAX_TEXT = 128, PADDED = 2 + MAX_TEXT, NONCE = 16, TAG = 16, MAX_BODY = PADDED + TAG };
  enum { T_FINAL = 0, T_MORE = 1, T_PING = 2, T_ACK = 3 };
  enum State : uint8_t { WAIT_HELLO, WAIT_PROOF, READY, FAILED };

  const char *device_;
  const uint8_t *key_, *shiftKey_;
  uint8_t shiftKeyLen_, offset_;
  uint32_t bootCount_ = 0, sessionCount_ = 0;

  State state_ = FAILED;
  bool inFrame_ = false, gotText_ = false, more_ = false;
  uint8_t skip_ = 0, count_ = 0, len_ = 0, textLen_ = 0;
  uint32_t recvN_ = 0, sendN_ = 0;
  unsigned long lastFrame_ = 0, frameStart_ = 0;
  uint8_t recvKey_[32], sendKey_[32];
  uint8_t buf_[MAX_BODY];

  bool fail() {
    state_ = FAILED;
    clean(recvKey_);
    clean(sendKey_);
    return false;
  }

  uint8_t shift(uint8_t i) const { return 1 + shiftKey_[i % shiftKeyLen_] % 7; }

  // Takes one byte from the wire: 1 = body complete, 0 = need more, -1 = bad.
  // Works byte by byte, so a small serial buffer is enough.
  int feed(uint8_t b) {
    if (!inFrame_) {
      if (b != 0xB5) return -1;
      inFrame_ = true;
      count_ = 0;
      skip_ = offset_;
      frameStart_ = millis();
      return 0;
    }
    if (skip_) { skip_--; return 0; }
    skip_ = offset_;
    uint8_t s = shift(count_);
    b = (uint8_t)((b >> s) | (b << (8 - s)));  // rotate right
    if (count_++ == 0) {
      len_ = b;
      return (len_ >= 1 && len_ <= MAX_BODY) ? 0 : -1;
    }
    buf_[count_ - 2] = b;
    if (count_ - 1 < len_) return 0;
    inFrame_ = false;
    return 1;
  }

  void writeFrame(Stream &io, const uint8_t *body, uint8_t n) {
    uint8_t out[32], used = 0;  // grouped, so WiFi doesn't send tiny packets
    out[used++] = 0xB5;
    for (uint8_t i = 0; i <= n; i++) {
      for (uint8_t f = 0; f <= offset_; f++) {
        uint8_t b;
        if (f < offset_) {
          b = (uint8_t)random(256);  // filler: security does not depend on it
        } else {
          uint8_t s = shift(i), d = i ? body[i - 1] : n;
          b = (uint8_t)((d << s) | (d >> (8 - s)));  // rotate left
        }
        out[used++] = b;
        if (used == sizeof(out)) { io.write(out, used); used = 0; }
      }
    }
    if (used) io.write(out, used);
  }

  void derive(const char *label, const uint8_t *hello, uint8_t helloLen,
              const uint8_t *nonce, uint8_t *out, uint8_t outLen) {
    SHA256 h;
    h.resetHMAC(key_, 32);
    h.update(label, 3);
    h.update(hello, helloLen);
    h.update(nonce, NONCE);
    h.finalizeHMAC(key_, 32, out, outLen);
  }

  static void setup(ChaChaPoly &c, const uint8_t *key, uint32_t n) {
    uint8_t iv[12] = {0};
    for (uint8_t i = 0; i < 4; i++) iv[11 - i] = (uint8_t)(n >> (8 * i));
    c.setKey(key, 32);
    c.setIV(iv, sizeof(iv));
  }

  void sendAck(Stream &io) {
    uint8_t body[1 + TAG];
    uint8_t t = T_ACK;
    ChaChaPoly c;
    setup(c, sendKey_, sendN_++);
    c.encrypt(body, &t, 1);
    c.computeTag(body + 1, TAG);
    writeFrame(io, body, sizeof(body));
  }

  bool handle(Stream &io) {
    gotText_ = false;
    if (state_ == WAIT_HELLO) return handleHello(io);

    if (len_ != PADDED + TAG || recvN_ == 0xFFFFFFFFUL) return false;
    // Every frame is padded: type (1), text length (1), text, zeros.
    uint8_t n = PADDED;
    {
      ChaChaPoly c;
      setup(c, recvKey_, recvN_++);
      c.decrypt(buf_, buf_, n);
      if (!c.checkTag(buf_ + n, TAG)) return false;  // wrong key, altered or replayed
    }
    uint8_t type = buf_[0];
    if (buf_[1] > MAX_TEXT) return false;
    if (state_ == WAIT_PROOF && (type != T_PING)) return false;
    if (type > T_PING) return false;
    state_ = READY;
    if (type != T_PING) {
      gotText_ = true;
      more_ = (type == T_MORE);
      textLen_ = buf_[1];
    }
    sendAck(io);
    return true;
  }

  bool handleHello(Stream &io) {
    uint8_t nameLen = strlen(device_);
    if (len_ != 2 + nameLen + NONCE || buf_[0] != 2 || buf_[1] != nameLen ||
        memcmp(buf_ + 2, device_, nameLen) != 0) return false;

    // Must never repeat: boot count + session count. The time is a bonus.
    uint8_t reply[NONCE + TAG] = {0};
    uint32_t parts[3] = {bootCount_, ++sessionCount_, (uint32_t)micros()};
    memcpy(reply, parts, sizeof(parts));

    derive("srv", buf_, len_, reply, reply + NONCE, TAG);
    derive("c2s", buf_, len_, reply, recvKey_, 32);
    derive("s2c", buf_, len_, reply, sendKey_, 32);
    state_ = WAIT_PROOF;
    writeFrame(io, reply, sizeof(reply));
    return true;
  }
};
