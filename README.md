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

## Статус версии `v0.1.2-beta`

> [!NOTE]
> Проект находится в статусе **бета-тестирования**:
> - **Wi-Fi:** стабильно открывается главная, превью и воспроизводится видео в **1080p** без обрывов.
> - **Мобильный интернет (особенно МегаФон):** находится в активной обкатке — скорость старта видео и стабильность сильно зависят от оператора, региона и текущей вышки/ТСПУ.

### Что нового в `v0.1.2-beta`

- **Исключён ложный откат при остановке VPN:** отмены подключений (`connect canceled`), остановка или перезапуск движка (`engine_gen`) больше не помечают пул WARP нездоровым и не переключают маршрут YouTube на локальный DPI.
- **Память рабочих пар `(endpoint, sni)` в SQLite:** хранится статистика по каждой сети (`best_rx_bytes`, `best_uptime_secs`, затухающие штрафы за `throttled` / `tx_without_rx` / `zero_rx_resets` / `verify_stalled`) с троттлингом записи и 20%-исследованием кандидатов, чтобы пул не залипал на одной паре.
- **Проактивная ротация make-before-break до лимита жизни:** по накопленным `rx_closed` (≥ 3 согласованных замеров) динамически выводится типичное время жизни соединения для сети и заранее открывается замена (`max_concurrent=1`, backoff) без разрыва активных потоков.
- **Реестр наблюдаемых SPKI в диагностике:** добавлена строка `SPKI Observed:` по эндпоинтам и сетям (без сырых SSID/BSSID); режим проверки остаётся мягким.

### Что нового в `v0.1.1-beta`

- **Быстрый детектор `tx_without_rx`:** распознаёт «мёртвые» воркеры MASQUE H2 (рост TX без полезного TCP RX) на Wi-Fi и мобильной сети за ~5 с без ложного сброса счётчиков от UDP DNS-проб `1.1.1.1:53`, с экспоненциальным backoff против штормов ротаций.
- **Однократный повтор потока до `TCP RST`:** при `rx=0B` в пределах 7 с буферизованный старт (`ClientHello` до 32 КБ) автоматически повторяется один раз на другом здоровом воркере.
- **Откат доменов YouTube на локальную DPI-фрагментацию:** при нездоровом пуле WARP или двойном `rx=0B` домены YouTube (`googlevideo.com`, `ytimg.com`, `ggpht.com`, `s.youtube.com`, `youtube.com`, `googleapis.com`) бесшовно уходят на локальный DPI-обход с гистерезисом возврата в WARP и мгновенным сбросом при смене сети (`Wi-Fi <-> cellular`).
- **Прямая проверка YouTube при автоподборе:** параллельная проверка `redirector.googlevideo.com` и `i.ytimg.com` с сохранением лучшего маршрута (`warp` / `local_dpi`) по `network_key` в БД для режима `auto`.
- **Память и рейтинг пар `(endpoint, sni)`:** поощрение пар с реальным TCP RX (≥ 32 КБ) и затухающий со временем штраф за `zero_rx_resets` / `tx_without_rx`.
- **Телеметрия и аудит безопасности:** добавлена сводка `WARP Telemetry:` в экспорт диагностики, кастомный `SoftChainCertVerifier` (rustls 0.23), валидация DNS-фолбэка, `allowBackup="false"`, строгий CSP, устранение не-тестовых `.unwrap()`/`.expect()`, лимит UDP/53 (`Semaphore`), проверка `protect_socket` и исправления гонок/утечек.

### Подготовка к SPKI-пиннингу (мягкий режим)

Проверка сертификатов MASQUE H2 работает в **мягком режиме** (предупреждение в диагностике без блокировки соединения); в экспорт диагностики выводится сводка `SPKI Observed:` по эндпоинтам и сетям.

- `eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555` — **наблюдался на MegaFon, требует подтверждения на других сетях** (в константы-пины `MASQUE_PINNED_SPKI_SHA256` не внесён до подтверждения).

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
