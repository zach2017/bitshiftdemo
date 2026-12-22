// Example for an ESP32: receives encrypted messages over WiFi and prints them.
//
// 1. Install the "Crypto" library by Rhys Weatherley.
// 2. Run keygen on your computer and copy keys/<device>.h here as keys.h.
// 3. Set the WiFi name and password below, then upload.
// 4. go run ./cmd/client -keys keys/<device>.json -addr <board address>:9000 "hi"
#include <WiFi.h>
#include <Preferences.h>
#include "keys.h"
#include "BitshiftReceiver.h"

const char *WIFI_NAME = "your-wifi";
const char *WIFI_PASSWORD = "your-password";

WiFiServer server(9000);
WiFiClient client;
BitshiftReceiver rx(BS_DEVICE, BS_KEY, BS_SHIFT_KEY, sizeof(BS_SHIFT_KEY), BS_OFFSET);

uint32_t nextBootCount() {
  Preferences p;
  uint32_t n = 0;
  if (p.begin("bitshift", false)) {
    n = p.getUInt("boots", 0) + 1;
    if (p.putUInt("boots", n) == 0) n = 0;
    p.end();
  }
  if (n == 0) {  // without a saved count, old sessions could be replayed
    Serial.println("cannot save boot count; stopping");
    while (true) delay(1000);
  }
  return n;
}

void setup() {
  Serial.begin(115200);
  WiFi.begin(WIFI_NAME, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) delay(250);
  Serial.println(WiFi.localIP());
  rx.begin(nextBootCount());
  server.begin();
}

void loop() {
  if (!client || !client.connected()) {  // one sender at a time
    client = server.available();
    if (client) rx.reset();
    return;
  }
  if (rx.poll(client)) {
    Serial.write(rx.text(), rx.length());  // use the message here
    if (!rx.more()) Serial.println();
  }
  if (rx.failed()) client.stop();
}
