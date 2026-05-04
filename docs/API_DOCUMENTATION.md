# API VPN Management System

Базовый URL: тот же хост, что и веб-панель (например `http://127.0.0.1:5000`).

**Аутентификация:** после успешного `POST /login` используются **сессионные cookie** (`Cookie` автоматически отправляется браузером при `credentials: "same-origin"` в `fetch`).

Формат успешного ответа JSON:

```json
{ "success": true, "data": { ... }, "message": "optional" }
```

Ошибка:

```json
{ "success": false, "error": "...", "message": "...", "code": "OPTIONAL_CODE" }
```

Примечания по совместимости:
- Для части auth-эндпоинтов сохраняются дополнительные top-level поля (например `require_totp`, `qr_png_base64`) для существующего UI.
- `GET /api/logs/datatables` возвращает формат DataTables (`draw`, `recordsTotal`, `recordsFiltered`, `data`) без общей обёртки `data`.

Безопасность транспорта и сессии:
- CSRF для `POST/PUT/PATCH/DELETE` через `X-CSRF-Token` или form field `csrf_token`.
- Флаги cookie и HTTPS-поведение задаются env-переменными `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_SAMESITE`, `FORCE_HTTPS`, `HSTS_MAX_AGE`.
- При `FORCE_HTTPS=True` backend отклоняет HTTP-запросы с `426 Use HTTPS`.

---

## Auth

| Метод | Путь | Описание |
|--------|------|----------|
| POST | `/login` | Тело JSON: `username`, `password`. IP клиента учитывается для `LoginAttempts`. |
| GET/POST | `/logout` | Завершение сессии; браузер — редирект на `/`. |
| GET | `/api/check-auth` | Ответ: `success`, `authenticated` (top-level) и `data.authenticated` (единый контракт). |

---

## Dashboard

| Метод | Путь |
|--------|------|
| GET | `/api/dashboard/stats` |
| GET | `/api/dashboard/chart-data` |
| GET | `/api/dashboard/top-users` |
| GET | `/api/dashboard/recent-events` |

---

## Users (часть требует роль `admin`)

| Метод | Путь |
|--------|------|
| GET | `/api/users` — опционально `?q=` поиск |
| POST | `/api/users` — создание + генерация VPN |
| GET | `/api/users/<id>` |
| PUT | `/api/users/<id>` — `email`, `role`, опционально `new_password` |
| DELETE | `/api/users/<id>` |
| POST | `/api/users/<id>/regenerate-ovpn` — отзыв старого сертификата, попытка сброса активной сессии через OpenVPN management, выпуск нового `.ovpn` |
| GET | `/api/users/<id>/config` — скачивание `.ovpn` |

---

## Connections

| Метод | Путь |
|--------|------|
| GET | `/api/connections/active` |
| - | Принудительный disconnect вручную не используется: сессия сбрасывается автоматически при `regenerate-ovpn`/`DELETE /api/users/<id>` |

---

## Logs

| Метод | Путь |
|--------|------|
| GET | `/api/logs` — `user_id`, `status`, `start_date`, `end_date`, `page`, `per_page` |
| GET | `/api/logs/<id>` |
| GET | `/api/logs/export?format=csv` |

---

## Security

| Метод | Путь |
|--------|------|
| GET | `/api/security/events` — `unread_only`, `type`, `severity`, `start_date`, `end_date` |
| POST | `/api/security/events/<id>/mark-read` |
| POST | `/api/security/events/mark-all-read` |

---

## Reports

| Метод | Путь |
|--------|------|
| POST | `/api/reports/generate` — тело: `{ "type": "daily|weekly|monthly|user|security", ... }` |
| GET | `/api/reports` |
| GET | `/api/reports/<filename>/download` |
| DELETE | `/api/reports/<filename>` |

---

## Settings

| Метод | Путь |
|--------|------|
| GET | `/api/settings` |
| PUT | `/api/settings` — `{ "settings": [ { "name", "value" } ] }` |
| GET | `/api/settings/openvpn` — чтение OpenVPN-полей из `.env` |
| PUT | `/api/settings/openvpn` — `{ "openvpn": { ... } }`, сохранение в `.env` |
| POST | `/api/settings/test-db` (alias: `/api/settings/test-db-connection`) |
| POST | `/api/settings/reset` |

---

## OpenVPN

| Метод | Путь |
|--------|------|
| GET | `/api/openvpn/status` |
| POST | `/api/openvpn/restart` |
| POST | `/api/openvpn/reload` |
