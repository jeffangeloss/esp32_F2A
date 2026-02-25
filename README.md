# Backend F2A para ESP32 + LCD + RTC

Backend de prueba para segundo factor (2FA/F2A) con codigos TOTP:

- El ESP32 genera el codigo usando un `secret` compartido.
- El RTC del ESP32 mantiene la hora para que el TOTP sea estable.
- El backend valida el codigo.
- Se usa SQLite para persistir dispositivos e intentos.

## Requisitos

- Python 3.10+

## Instalacion

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Ejecutar

```bash
uvicorn app.main:app --reload
```

Servidor en:

`http://127.0.0.1:8000`

Swagger:

`http://127.0.0.1:8000/docs`

## Flujo de prueba rapido

1. Registrar un dispositivo (simula tu ESP32):

```bash
curl -X POST "http://127.0.0.1:8000/devices" ^
  -H "Content-Type: application/json" ^
  -d "{\"name\":\"esp32-lab\"}"
```

Respuesta ejemplo:

```json
{
  "device_id": "a0d0c4f1-5ce9-48fb-8fdf-2b0437f6e0a0",
  "name": "esp32-lab",
  "secret": "JBSWY3DPEHPK3PXP",
  "interval_seconds": 60,
  "digits": 6,
  "created_at": "2026-02-25T18:01:11.831761+00:00"
}
```

2. Generar codigo actual (solo debug backend, no usar en produccion):

```bash
curl "http://127.0.0.1:8000/devices/<DEVICE_ID>/debug/current-code"
```

3. Validar el codigo:

```bash
curl -X POST "http://127.0.0.1:8000/otp/verify" ^
  -H "Content-Type: application/json" ^
  -d "{\"device_id\":\"<DEVICE_ID>\",\"code\":\"123456\"}"
```

## Variables de entorno

- `OTP_INTERVAL_SECONDS` (default `60`)
- `OTP_DIGITS` (default `6`)
- `OTP_ALLOWED_DRIFT_STEPS` (default `1`)  
  Permite desfase de reloj entre ESP32 y backend (ej: `1` acepta paso anterior/actual/siguiente).
- `DB_PATH` (default `f2a.db`)

## Integracion con ESP32

1. Guarda el `secret` del dispositivo en el ESP32 (flash segura si es posible).
2. Sincroniza hora del RTC (NTP al inicio + RTC para continuidad).
3. Genera TOTP cada `OTP_INTERVAL_SECONDS`.
4. Muestra codigo en LCD y envialo al backend para validar.

Con TOTP, "el codigo dura en el ESP" exactamente el intervalo configurado (por defecto, 60 segundos).

## Sketch ESP32 (.ino)

Archivo incluido:

- `ESP32_F2A.ino`

Antes de compilar, edita en el sketch:

1. `WIFI_SSID` y `WIFI_PASSWORD`
2. `BACKEND_URL` (IP local de tu backend, ej. `http://192.168.1.100:8000`)
3. `DEVICE_ID` y `BASE32_SECRET` obtenidos desde `POST /devices`

El sketch:

- Usa `RTC DS3231` para el tiempo.
- Genera TOTP cada 60 segundos.
- Muestra OTP y tiempo restante en LCD I2C (`0x27`, 16x2).
- Envia el OTP al backend (`/otp/verify`) una vez por ventana de 60s.
