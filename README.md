# StarkBypass

Локальное Android-приложение на **Rust + Tauri v2** для обхода DPI (ТСПУ) и стабилизации работы YouTube, Telegram и Discord **без root и без аренды сторонних серверов**.

## Скриншоты

<p align="center">
  <img src="docs/screenshots/home.png" width="22%" alt="Главный экран" />
  <img src="docs/screenshots/settings.png" width="22%" alt="Настройки" />
  <img src="docs/screenshots/tunnel.png" width="22%" alt="Туннель YouTube" />
  <img src="docs/screenshots/diagnostics.png" width="22%" alt="Диагностика и логи" />
</p>

## Возможности

- **Локальный DPI-split (без root):** фрагментация TLS ClientHello (`tls_record`, `sni_oob`, `tls_record_oob`, модификация HTTP Host) и сброс QUIC (UDP:443) прямо в локальном `VpnService` + `smoltcp` движке.
- **Туннель MASQUE H2 / WARP:** встроенный многопоточный туннель IP-over-HTTP/2 (TCP:443) для YouTube и опционально Discord (текст/медиа) с обходом 16KB-отсечек, разводкой воркеров по разным edge IP и плавной ротацией make-before-break.
- **Автоподбор стратегий под сеть:** параллельная проверка стратегий DPI и сохранение лучшей отдельно для каждой Wi-Fi и мобильной сети (с поддержкой Dual-SIM).
- **Telegram WS-прокси:** автономный локальный MTProto-over-WSS прокси (`127.0.0.1:1443`) с автоматическим переключением на Cloudflare-резерв при недоступности прямых DC.
- **Профили `WI-FI` и `CELL`:** автоматическое (или ручное) переключение параметров — 3 воркера и широкие окна на Wi-Fi, 2 воркера с защитой от TCP-over-TCP и детекцией шейпинга на мобильной сети.
- **Умный DNS-over-HTTPS (DoH):** кэширование (включая stale-while-error), автоматический cooldown сбойных резолверов (`1.1.1.1` → `8.8.8.8` → `9.9.9.9` → `1.0.0.1` → `94.140.14.14`), фолбэк DNS через активный MASQUE H2 туннель и обучение мёртвых `/24`-подсетей GGC под текущую сеть.
- **Раздельное туннелирование (Split Tunneling):** выбор конкретных приложений или списка исключений, плюс встроенный экран диагностики и экспорта логов.

## Статус версии `v0.1.0-beta`

> [!NOTE]
> Проект находится в статусе **бета-тестирования**:
> - **Wi-Fi:** стабильно открывается главная, превью и воспроизводится видео в **1080p** без обрывов.
> - **Мобильный интернет (особенно МегаФон):** находится в активной обкатке — скорость старта видео и стабильность сильно зависят от оператора, региона и текущей вышки/ТСПУ. В этой версии добавлены быстрый failover SNI, защита от раздутия TX и поочерёдная ротация зашейпленных воркеров.

## Установка APK

1. Скачайте универсальный `app-universal-release.apk` со страницы [Releases](../../releases).
2. Разрешите установку из неизвестных источников на Android 7.0+ (API 24+).
3. Откройте приложение, нажмите кнопку подключения и подтвердите системный запрос `VpnService`.

## Сборка из исходников

### Требования

- **Rust** (`rustup`) с таргетами Android:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi
  ```
- **Tauri CLI v2** (`cargo install tauri-cli`)
- **Android SDK + NDK 28.x** и **JDK 17+** (`ANDROID_HOME`, `NDK_HOME`)
- **Node.js** (для проверки `ui/js/`)

### Подпись Release APK

Создайте собственный keystore и файл `src-tauri/gen/android/app/keystore.properties` (оба игнорируются `.gitignore`):

```properties
storeFile=my-release.jks
storePassword=YOUR_STORE_PASSWORD
keyAlias=starkbypass
keyPassword=YOUR_KEY_PASSWORD
```

### Команды сборки и проверки

```bash
# Юнит-тесты и clippy
cd src-tauri
cargo test --lib
cargo clippy --workspace --all-targets -- -D warnings

# Сборка универсального Release APK (arm64-v8a + armeabi-v7a)
cd ..
cargo tauri android build --apk --target aarch64 --target armv7
```

Готовый APK появится по пути:
`src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk`
