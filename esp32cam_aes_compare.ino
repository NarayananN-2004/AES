/*
  ESP32-CAM — AES-128 / AES-192 / AES-256 Comparative Benchmark
  -----------------------------------------------------------------
  Board: AI-Thinker ESP32-CAM module

  WHAT THIS DOES:
  Same capture -> encrypt -> serve pipeline as before, but the AES key
  size is now switchable with ONE line (see AES_MODE below), so you can
  re-flash three times (128 / 192 / 256) and get a fair, like-for-like
  comparison on identical hardware, identical photo, identical network.

  HOW KEY SIZE WORKS WITH mbedtls:
  mbedtls_aes_setkey_enc() detects the AES variant purely from the LENGTH
  of the key you give it:
      16 bytes -> AES-128  (10 rounds)
      24 bytes -> AES-192  (12 rounds)
      32 bytes -> AES-256  (14 rounds)
  There is no separate "mode" flag — you do not need three different
  functions, just three different key lengths. The IV is ALWAYS 16 bytes
  for all three, regardless of key size (that's the AES block size,
  fixed for every variant).

  HOW TO RUN THE COMPARISON:
  1. Set AES_MODE to 128, flash, run a few /capture requests, record metrics.
  2. Change AES_MODE to 192, re-flash, repeat.
  3. Change AES_MODE to 256, re-flash, repeat.
  4. Compare the Serial Monitor / Python printed metrics across all three.

  Everything else (camera config, WiFi, web server, wiring) is identical
  to your AES-128-only version.
*/

#include "esp_camera.h"
#include <WiFi.h>
#include <WebServer.h>
#include "mbedtls/aes.h"

// ============================================================
//   *** SET THIS BEFORE EACH FLASH: 128, 192, or 256 ***
// ============================================================
#define AES_MODE 256   // <-- change to 192 or 256 for the other two tests

// ---------------- AI-Thinker ESP32-CAM pin map ----------------
#define PWDN_GPIO_NUM     32
#define RESET_GPIO_NUM    -1
#define XCLK_GPIO_NUM      0
#define SIOD_GPIO_NUM     26
#define SIOC_GPIO_NUM     27
#define Y9_GPIO_NUM       35
#define Y8_GPIO_NUM       34
#define Y7_GPIO_NUM       39
#define Y6_GPIO_NUM       36
#define Y5_GPIO_NUM       21
#define Y4_GPIO_NUM       19
#define Y3_GPIO_NUM       18
#define Y2_GPIO_NUM        5
#define VSYNC_GPIO_NUM    25
#define HREF_GPIO_NUM     23
#define PCLK_GPIO_NUM     22

// ---------------- WiFi Credentials ----------------
const char* ssid     = "hi";
const char* password = "14112004";

// ---------------- AES Keys for each variant ----------------
// IMPORTANT: lengths must be EXACT —
//   128-bit key = 16 characters
//   192-bit key = 24 characters
//   256-bit key = 32 characters
// These must match the corresponding key in your Python script exactly.
// NOTE: keys are declared as brace-initializer byte lists, NOT string
// literals. A string literal like "CamSecretKey567!" is actually 17 bytes
// in C (16 visible chars + an implicit trailing '\0'), which will not fit
// into a 16-byte array and causes a compile error ("initializer-string...
// is too long"). Writing it out as individual char bytes avoids the
// hidden null terminator entirely, so the array holds EXACTLY the key
// bytes mbedtls expects — no more, no less.
#if AES_MODE == 128
  static const uint8_t AES_KEY[16] = {
    'C','a','m','S','e','c','r','e','t','K','e','y','5','6','7','!'
  };          // 16 bytes
  #define AES_KEY_BITS 128
#elif AES_MODE == 192
  static const uint8_t AES_KEY[24] = {
    'C','a','m','S','e','c','r','e','t','K','e','y','1','9','2','B','i','t','L','o','n','g','K','!'
  };  // 24 bytes
  #define AES_KEY_BITS 192
#elif AES_MODE == 256
  static const uint8_t AES_KEY[32] = {
    'C','a','m','S','e','c','r','e','t','K','e','y','2','5','6','B','i','t','L','o','n','g','e','r','K','e','y','H','e','r','e','X'
  }; // 32 bytes
  #define AES_KEY_BITS 256
#else
  #error "AES_MODE must be 128, 192, or 256"
#endif

// IV is ALWAYS 16 bytes regardless of AES_MODE — this is the AES block size,
// not related to key length. Same convention as your AES-128-only sketch.
static const char AES_IV[17] = "CamInitVect890!#";  // exactly 16 chars

WebServer server(80);

// ============================================================
//   CAMERA INIT  (unchanged from your working sketch)
// ============================================================
bool initCamera() {
  camera_config_t config;
  config.ledc_channel = LEDC_CHANNEL_0;
  config.ledc_timer   = LEDC_TIMER_0;
  config.pin_d0 = Y2_GPIO_NUM;
  config.pin_d1 = Y3_GPIO_NUM;
  config.pin_d2 = Y4_GPIO_NUM;
  config.pin_d3 = Y5_GPIO_NUM;
  config.pin_d4 = Y6_GPIO_NUM;
  config.pin_d5 = Y7_GPIO_NUM;
  config.pin_d6 = Y8_GPIO_NUM;
  config.pin_d7 = Y9_GPIO_NUM;
  config.pin_xclk = XCLK_GPIO_NUM;
  config.pin_pclk = PCLK_GPIO_NUM;
  config.pin_vsync = VSYNC_GPIO_NUM;
  config.pin_href = HREF_GPIO_NUM;
  config.pin_sscb_sda = SIOD_GPIO_NUM;
  config.pin_sscb_scl = SIOC_GPIO_NUM;
  config.pin_pwdn = PWDN_GPIO_NUM;
  config.pin_reset = RESET_GPIO_NUM;
  config.xclk_freq_hz = 20000000;
  config.pixel_format = PIXFORMAT_JPEG;

  if (psramFound()) {
    config.frame_size = FRAMESIZE_SVGA;   // 800x600
    config.jpeg_quality = 12;
    config.fb_count = 2;
  } else {
    config.frame_size = FRAMESIZE_QVGA;   // 320x240
    config.jpeg_quality = 15;
    config.fb_count = 1;
  }

  esp_err_t err = esp_camera_init(&config);
  if (err != ESP_OK) {
    Serial.printf("Camera init failed with error 0x%x\n", err);
    return false;
  }
  return true;
}

// ============================================================
//   AES ENCRYPTION (key length determines 128/192/256 automatically)
// ============================================================

bool aesEncryptBuffer(const uint8_t* inputBuf, size_t inputLen,
                       uint8_t** outBuf, size_t* outLen) {
  int padLen = 16 - (inputLen % 16);
  if (padLen == 0) padLen = 16;
  size_t paddedLen = inputLen + padLen;

  uint8_t* paddedInput = (uint8_t*) malloc(paddedLen);
  if (!paddedInput) {
    Serial.println("[AES] ERROR: malloc failed for paddedInput");
    return false;
  }
  memcpy(paddedInput, inputBuf, inputLen);
  for (size_t i = inputLen; i < paddedLen; i++) {
    paddedInput[i] = (uint8_t)padLen;
  }

  uint8_t* ciphertext = (uint8_t*) malloc(paddedLen);
  if (!ciphertext) {
    Serial.println("[AES] ERROR: malloc failed for ciphertext");
    free(paddedInput);
    return false;
  }

  uint8_t iv_copy[16];
  memcpy(iv_copy, AES_IV, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  // AES_KEY_BITS (128/192/256) tells mbedtls which variant to use —
  // this is the ONLY line that changes behavior between the 3 modes.
  mbedtls_aes_setkey_enc(&aes, AES_KEY, AES_KEY_BITS);
  int ret = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, paddedLen, iv_copy, paddedInput, ciphertext);
  mbedtls_aes_free(&aes);
  free(paddedInput);

  if (ret != 0) {
    Serial.println("[AES] ERROR: mbedtls_aes_crypt_cbc returned " + String(ret));
    free(ciphertext);
    return false;
  }

  size_t finalLen = 16 + paddedLen;
  uint8_t* finalBuf = (uint8_t*) malloc(finalLen);
  if (!finalBuf) {
    Serial.println("[AES] ERROR: malloc failed for finalBuf");
    free(ciphertext);
    return false;
  }
  memcpy(finalBuf, AES_IV, 16);
  memcpy(finalBuf + 16, ciphertext, paddedLen);
  free(ciphertext);

  *outBuf = finalBuf;
  *outLen = finalLen;
  return true;
}

// ============================================================
//   WEB SERVER HANDLERS
// ============================================================

void handleRoot() {
  String html = "<html><body style='font-family:Arial;background:#101418;color:#eee;padding:20px'>";
  html += "<h2>ESP32-CAM AES-" + String(AES_KEY_BITS) + " Encrypted Capture</h2>";
  html += "<p>Visit <a href='/capture' style='color:#4CAF50'>/capture</a> to take a photo and download it AES-" + String(AES_KEY_BITS) + "-encrypted.</p>";
  html += "</body></html>";
  server.send(200, "text/html", html);
}

void handleCapture() {
  uint32_t heapBefore = ESP.getFreeHeap();
  unsigned long t0 = millis();

  Serial.println("[CAM] capturing frame...");
  camera_fb_t* fb = esp_camera_fb_get();
  if (!fb) {
    Serial.println("[CAM] ERROR: capture failed");
    server.send(500, "text/plain", "Camera capture failed");
    return;
  }
  unsigned long t1 = millis();
  Serial.printf("[CAM] captured %u bytes in %lu ms\n", fb->len, t1 - t0);

  uint8_t* encryptedBuf = nullptr;
  size_t encryptedLen = 0;
  bool ok = aesEncryptBuffer(fb->buf, fb->len, &encryptedBuf, &encryptedLen);

  unsigned long t2 = millis();
  uint32_t heapAfterEncrypt = ESP.getFreeHeap();

  size_t originalLen = fb->len;
  esp_camera_fb_return(fb);

  if (!ok) {
    server.send(500, "text/plain", "Encryption failed");
    return;
  }

  unsigned long encryptMs = t2 - t1;
  size_t overheadBytes = encryptedLen - originalLen;
  uint32_t heapUsedByEncrypt = heapBefore - heapAfterEncrypt;

  Serial.println("---- PERFORMANCE METRICS ----");
  Serial.printf("AES variant       : AES-%d\n", AES_KEY_BITS);
  Serial.printf("Capture time      : %lu ms\n", t1 - t0);
  Serial.printf("Encryption time   : %lu ms\n", encryptMs);
  Serial.printf("Original size     : %u bytes\n", (unsigned)originalLen);
  Serial.printf("Encrypted size    : %u bytes\n", (unsigned)encryptedLen);
  Serial.printf("Overhead          : %u bytes (IV + padding)\n", (unsigned)overheadBytes);
  Serial.printf("Free heap before  : %u bytes\n", heapBefore);
  Serial.printf("Free heap after   : %u bytes\n", heapAfterEncrypt);
  Serial.printf("Heap used (approx): %u bytes\n", heapUsedByEncrypt);
  Serial.printf("Throughput        : %.2f KB/s\n", (originalLen / 1024.0) / (encryptMs / 1000.0));
  Serial.println("------------------------------");

  server.sendHeader("Content-Disposition", "attachment; filename=capture.enc");
  server.sendHeader("X-AES-Bits", String(AES_KEY_BITS));
  server.sendHeader("X-Capture-Ms", String(t1 - t0));
  server.sendHeader("X-Encrypt-Ms", String(encryptMs));
  server.sendHeader("X-Original-Bytes", String((unsigned)originalLen));
  server.sendHeader("X-Heap-Free", String(heapAfterEncrypt));
  server.send_P(200, "application/octet-stream", (const char*)encryptedBuf, encryptedLen);

  free(encryptedBuf);
}

void setup() {
  Serial.begin(115200);
  Serial.println();
  Serial.printf("=== Running AES-%d benchmark build ===\n", AES_KEY_BITS);

  if (!initCamera()) {
    Serial.println("Camera init failed — check wiring/board selection. Halting.");
    while (true) delay(1000);
  }
  Serial.println("Camera initialized OK.");
  Serial.printf("Baseline free heap : %u bytes\n", ESP.getFreeHeap());
  Serial.printf("PSRAM found        : %s\n", psramFound() ? "yes" : "no");
  if (psramFound()) {
    Serial.printf("Free PSRAM         : %u bytes\n", ESP.getFreePsram());
  }

  WiFi.begin(ssid, password);
  Serial.print("Connecting to WiFi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(400);
    Serial.print(".");
  }
  Serial.println();
  Serial.print("Connected. IP address: ");
  Serial.println(WiFi.localIP());
  Serial.println("Open http://" + WiFi.localIP().toString() + "/capture to take + download an AES-" + String(AES_KEY_BITS) + " encrypted photo");

  server.on("/", handleRoot);
  server.on("/capture", handleCapture);
  server.begin();
}

void loop() {
  server.handleClient();
  delay(10);
}
