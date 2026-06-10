# Схема базы данных VPN_Management

Документ описывает актуальную схему БД, используемую приложением.

## Общая модель

- `Users` — учётные записи веб-панели и соответствие VPN-пользователям.
- `ConnectionLogs` — история VPN-сессий (подключение/отключение/трафик).
- `SecurityEvents` — события анализатора безопасности.
- `Settings` — настраиваемые пороги и параметры анализа.
- `LoginAttempts` — неудачные попытки входа для anti-bruteforce.

## Таблицы

### `Users`

- `user_id` `INT IDENTITY PRIMARY KEY`
- `username` `VARCHAR(50) UNIQUE NOT NULL`
- `email` `VARCHAR(100)`
- `password_hash` `VARCHAR(255)`
- `vpn_certificate_path` `VARCHAR(255)`
- `is_active` `BIT DEFAULT 1`
- `created_at` `DATETIME DEFAULT GETDATE()`
- `updated_at` `DATETIME`
- `last_login` `DATETIME`
- `role` `VARCHAR(20) DEFAULT 'user'`

Индексы:
- PK на `user_id`
- UNIQUE на `username`
- `IX_Users_Email` на `email`

### `ConnectionLogs`

- `log_id` `INT IDENTITY PRIMARY KEY`
- `user_id` `INT FOREIGN KEY -> Users(user_id)`
- `connection_time` `DATETIME NOT NULL`
- `disconnection_time` `DATETIME`
- `ip_address` `VARCHAR(45)`
- `vpn_ip_address` `VARCHAR(45)`
- `bytes_sent` `BIGINT DEFAULT 0`
- `bytes_received` `BIGINT DEFAULT 0`
- `status` `VARCHAR(20)` (`connected`, `disconnected`, `failed`)
- `connection_duration` `INT` (сек)

Индексы:
- PK на `log_id`
- FK на `user_id`
- `IX_ConnectionLogs_ConnectionTime` на `connection_time`
- `IX_ConnectionLogs_Status` на `status`

### `SecurityEvents`

- `event_id` `INT IDENTITY PRIMARY KEY`
- `user_id` `INT NULL FOREIGN KEY -> Users(user_id)`
- `event_type` `VARCHAR(50)`
- `severity` `VARCHAR(20)` (`low`, `medium`, `high`, `critical`)
- `description` `TEXT`
- `ip_address` `VARCHAR(45)`
- `event_time` `DATETIME DEFAULT GETDATE()`
- `is_read` `BIT DEFAULT 0`

Индексы:
- PK на `event_id`
- FK на `user_id`
- `IX_SecurityEvents_EventType` на `event_type`
- `IX_SecurityEvents_Severity` на `severity`
- `IX_SecurityEvents_EventTime` на `event_time`

### `Settings`

- `setting_id` `INT IDENTITY PRIMARY KEY`
- `setting_name` `VARCHAR(100) UNIQUE`
- `setting_value` `TEXT`
- `description` `TEXT`
- `updated_at` `DATETIME DEFAULT GETDATE()`

Типовые значения:
- `max_simultaneous_connections`
- `night_hours_start`
- `night_hours_end`
- `max_traffic_gb_per_session`
- `failed_login_threshold`
- `certificate_expiry_warning_days`

### `LoginAttempts`

- `attempt_id` `INT IDENTITY PRIMARY KEY`
- `ip_address` `VARCHAR(45) NOT NULL`
- `username` `VARCHAR(100) NULL`
- `attempt_time` `DATETIME DEFAULT GETDATE()`

Индексы:
- `IX_LoginAttempts_Time` на `attempt_time`
- `IX_LoginAttempts_IP` на `ip_address`

## Связи

- `Users (1) -> (N) ConnectionLogs`
- `Users (1) -> (N) SecurityEvents`

`ON DELETE CASCADE` явно не задан, поэтому удаление пользователя выполняется прикладной логикой.

## Инициализация и миграции

- Полная инициализация: `database/init_database.sql`
- Миграция попыток входа: `database/migration_002_login_attempts.sql`
