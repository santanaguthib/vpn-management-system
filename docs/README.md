# Система управления VPN (OpenVPN + Flask + MS SQL Server)

Веб-панель администратора для учёта пользователей, мониторинга подключений, аудита безопасности и отчётности. Стек: **Python 3.12**, **Flask 2.3**, **pyodbc**, **MS SQL Server**, **OpenVPN Community** + **EasyRSA 3**.

## Возможности (Must Have / Should Have)

| Область | Реализация |
|---------|------------|
| БД | Таблицы `Users`, `ConnectionLogs`, `SecurityEvents`, `Settings`, `LoginAttempts` — скрипт `database/init_database.sql` |
| Пользователи | CRUD через API и UI; поиск `GET /api/users?q=` |
| Сертификаты и .ovpn | `easyrsa build-client-full <user> nopass` + сборка из шаблона `openvpn/client.ovpn.template` |
| Мониторинг | Парсинг `openvpn-status.log` каждые 30 с, запись в `ConnectionLogs` |
| Безопасность | Множественные сессии, ночь, трафик, новый IP, неудачные входы (по IP), истечение сертификата |
| Отчёты | Ежедневные / недельные / месячные CSV по расписанию + ручная генерация всех типов |
| Планировщик | APScheduler: мониторинг, security, отчёты, очистка логов, проверка сертификатов |
| UI | Bootstrap 5, Font Awesome, графики Chart.js на Dashboard |

## Быстрый старт

1. Установите **Python 3.12**, **ODBC Driver 18 for SQL Server**, **SQL Server**, **OpenVPN** и инициализируйте **EasyRSA** (см. `docs/INSTALL.md`).
2. Скопируйте `.env.example` → `.env`, заполните `DB_*` и блок **OpenVPN**.
3. Выполните `database/init_database.sql` в SSMS.
4. Если БД уже была без `LoginAttempts`, выполните `database/migration_002_login_attempts.sql`.
5. Виртуальное окружение и зависимости:
   ```powershell
   cd C:\DP
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r backend\requirements.txt
   ```
6. Создайте веб-админа:
   ```powershell
   python backend\scripts\create_admin.py
   ```
7. Запуск:
   ```powershell
   python backend\main.py
   ```
8. Браузер: `http://127.0.0.1:5000` — вход `admin` / пароль из шага 6 (по умолчанию в скрипте задаётся `admin123`, если не переопределён `.env`).

## Переменные окружения (важное)

- **`OPENVPN_EASY_RSA_PATH`** — корень EasyRSA (рядом `easyrsa.bat` или `easyrsa`, папка `pki/`).
- **`OPENVPN_REMOTE_HOST`** — внешний IP или DNS, который попадёт в `.ovpn`.
- **`OPENVPN_STATUS_LOG`** — тот же путь, что в `status` в `server.conf`.
- **`OPENVPN_CLIENT_CONFIGS`** — каталог выгрузки `.ovpn` (должен совпадать с правами пользователя службы OpenVPN при необходимости).
- **`SESSION_COOKIE_SECURE`**, **`SESSION_COOKIE_SAMESITE`** — политика cookie для веб-сессии.
- **`FORCE_HTTPS`**, **`HSTS_MAX_AGE`** — принудительный HTTPS и HSTS для production.

## Структура репозитория

```
backend/          — Flask, модули, API
frontend/         — шаблоны Jinja2 и статика
database/         — SQL-скрипты
openvpn/          — шаблоны client/server
logs/             — app.log, reports/
docs/             — документация
```

## API (кратко)

Аутентификация: сессионные cookie после `POST /login` (JSON или form).

Основные префиксы: `/api/users`, `/api/connections`, `/api/logs`, `/api/security/events`, `/api/reports`, `/api/settings`, `/api/openvpn/status`.

Примечание по управлению сессиями: отдельного ручного `disconnect` endpoint нет; активная сессия пользователя сбрасывается автоматически при `POST /api/users/<id>/regenerate-ovpn` и при удалении пользователя.

Подробные методы и примеры — в `docs/API_DOCUMENTATION.md`.
Описание структуры БД — в `docs/DATABASE_SCHEMA.md`.
Рекомендации по защите SQL Server и строке ODBC — в `docs/DB_SECURITY.md`.

## Публикация в Git

В репозиторий не должны попадать `.env`, каталог `.venv/`, `logs/`, ключи `easy-rsa-work/pki/` и рантайм-файлы OpenVPN — см. **`.gitignore`**. Перед `git push` проверьте: `git status` и при необходимости `git check-ignore -v <путь>`.

После установки **Git for Windows** из корня репозитория:

```powershell
.\init_git_repo.ps1 -Commit
git branch -M main
git remote add origin https://github.com/<user>/<repo>.git
git push -u origin main
```

## Лицензия и назначение

Проект ориентирован на учебную/дипломную защиту и внутренний контур администрирования. Перед выводом в интернет настройте **HTTPS** (reverse proxy), сильный **`FLASK_SECRET_KEY`** и ограничение доступа по сети.
