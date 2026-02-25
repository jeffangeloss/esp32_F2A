#include <WiFi.h>
#include <HTTPClient.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <RTClib.h>
#include <mbedtls/md.h>

/*
  Librerias requeridas (Arduino IDE / PlatformIO):
  - WiFi (incluida con ESP32 core)
  - HTTPClient (incluida con ESP32 core)
  - Wire (incluida)
  - LiquidCrystal_I2C
  - RTClib (Adafruit)
*/

// ===== Configuracion =====
const char* WIFI_SSID = "TU_SSID";
const char* WIFI_PASSWORD = "TU_PASSWORD";

// Ejemplo: "http://192.168.1.100:8000"
const char* BACKEND_URL = "http://192.168.1.100:8000";
const char* DEVICE_ID = "PEGA_AQUI_DEVICE_ID";
const char* BASE32_SECRET = "PEGA_AQUI_SECRET_BASE32";

const uint32_t OTP_INTERVAL_SECONDS = 60;
const uint8_t OTP_DIGITS = 6;
const bool AUTO_VERIFY_WITH_BACKEND = true;

LiquidCrystal_I2C lcd(0x27, 16, 2);
RTC_DS3231 rtc;

String currentOtp = "------";
uint32_t lastStep = 0xFFFFFFFF;
String statusText = "INIT";
unsigned long statusUntilMs = 0;

uint32_t pow10u(uint8_t exp) {
  uint32_t value = 1;
  for (uint8_t i = 0; i < exp; i++) {
    value *= 10;
  }
  return value;
}

int8_t base32Value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a';
  if (c >= '2' && c <= '7') return c - '2' + 26;
  return -1;
}

size_t decodeBase32(const char* input, uint8_t* output, size_t outputMaxLen) {
  uint32_t buffer = 0;
  uint8_t bitsLeft = 0;
  size_t outLen = 0;

  while (*input) {
    char c = *input++;
    if (c == '=' || c == ' ' || c == '\n' || c == '\r' || c == '\t') {
      continue;
    }
    int8_t val = base32Value(c);
    if (val < 0) {
      return 0;
    }

    buffer = (buffer << 5) | static_cast<uint32_t>(val);
    bitsLeft += 5;

    while (bitsLeft >= 8) {
      bitsLeft -= 8;
      if (outLen >= outputMaxLen) {
        return 0;
      }
      output[outLen++] = static_cast<uint8_t>((buffer >> bitsLeft) & 0xFF);
    }
  }
  return outLen;
}

String generateTotp(uint32_t unixTime) {
  uint8_t secretBytes[64];
  size_t secretLen = decodeBase32(BASE32_SECRET, secretBytes, sizeof(secretBytes));
  if (secretLen == 0) {
    return "ERRSEC";
  }

  uint64_t counter = unixTime / OTP_INTERVAL_SECONDS;
  uint8_t msg[8];
  for (int i = 7; i >= 0; --i) {
    msg[i] = static_cast<uint8_t>(counter & 0xFF);
    counter >>= 8;
  }

  unsigned char hmac[20];
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
  if (mdInfo == nullptr) {
    return "ERRSHA";
  }
  int rc = mbedtls_md_hmac(mdInfo, secretBytes, secretLen, msg, sizeof(msg), hmac);
  if (rc != 0) {
    return "ERRHMA";
  }

  uint8_t offset = hmac[19] & 0x0F;
  uint32_t binaryCode =
      ((hmac[offset] & 0x7F) << 24) |
      ((hmac[offset + 1] & 0xFF) << 16) |
      ((hmac[offset + 2] & 0xFF) << 8) |
      (hmac[offset + 3] & 0xFF);

  uint32_t otpValue = binaryCode % pow10u(OTP_DIGITS);
  char buff[10];
  snprintf(buff, sizeof(buff), "%0*u", OTP_DIGITS, otpValue);
  return String(buff);
}

void setStatus(const String& text, unsigned long durationMs) {
  statusText = text;
  statusUntilMs = millis() + durationMs;
}

bool connectWifi() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 15000) {
    delay(250);
  }

  return WiFi.status() == WL_CONNECTED;
}

void sendOtpToBackend(const String& otpCode) {
  if (!AUTO_VERIFY_WITH_BACKEND) return;
  if (strlen(DEVICE_ID) == 0 || String(DEVICE_ID).startsWith("PEGA_AQUI")) {
    setStatus("NO_DEVICE_ID", 4000);
    return;
  }
  if (WiFi.status() != WL_CONNECTED) {
    setStatus("WIFI_DOWN", 3000);
    return;
  }

  HTTPClient http;
  String endpoint = String(BACKEND_URL) + "/otp/verify";
  http.begin(endpoint);
  http.addHeader("Content-Type", "application/json");

  String payload = "{\"device_id\":\"" + String(DEVICE_ID) + "\",\"code\":\"" + otpCode + "\"}";
  int httpCode = http.POST(payload);
  String body = http.getString();
  http.end();

  if (httpCode >= 200 && httpCode < 300) {
    if (body.indexOf("\"valid\":true") >= 0) {
      setStatus("VALID", 5000);
    } else {
      setStatus("INVALID", 5000);
    }
  } else {
    setStatus("HTTP_" + String(httpCode), 4000);
  }

  Serial.print("POST /otp/verify -> ");
  Serial.print(httpCode);
  Serial.print(" | ");
  Serial.println(body);
}

void setupRtc() {
  if (!rtc.begin()) {
    setStatus("RTC_ERROR", 10000);
    while (true) {
      delay(1000);
    }
  }

  if (rtc.lostPower()) {
    rtc.adjust(DateTime(F(__DATE__), F(__TIME__)));
    setStatus("RTC_SET_BUILD", 4000);
  }
}

void updateDisplay(uint32_t unixTime) {
  uint32_t elapsed = unixTime % OTP_INTERVAL_SECONDS;
  uint32_t remain = OTP_INTERVAL_SECONDS - elapsed;
  if (remain == 0) remain = OTP_INTERVAL_SECONDS;

  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("OTP:");
  lcd.print(currentOtp);

  lcd.setCursor(0, 1);
  lcd.print("T-");
  lcd.print(remain);
  lcd.print("s ");

  if (millis() < statusUntilMs) {
    lcd.print(statusText.substring(0, 8));
  } else {
    lcd.print("READY");
  }
}

void setup() {
  Serial.begin(115200);
  delay(400);

  Wire.begin();
  lcd.init();
  lcd.backlight();
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("ESP32 F2A");
  lcd.setCursor(0, 1);
  lcd.print("Iniciando...");

  setupRtc();

  if (connectWifi()) {
    setStatus("WIFI_OK", 3000);
    Serial.print("WiFi conectado. IP: ");
    Serial.println(WiFi.localIP());
  } else {
    setStatus("WIFI_FAIL", 5000);
    Serial.println("No se pudo conectar a WiFi.");
  }
}

void loop() {
  DateTime now = rtc.now();
  uint32_t unixTime = now.unixtime();
  uint32_t step = unixTime / OTP_INTERVAL_SECONDS;

  if (step != lastStep) {
    currentOtp = generateTotp(unixTime);
    lastStep = step;

    Serial.print("Nuevo OTP: ");
    Serial.println(currentOtp);

    sendOtpToBackend(currentOtp);
  }

  updateDisplay(unixTime);
  delay(250);
}
