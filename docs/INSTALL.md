# Установка и развёртывание VPN Management System

Документ описывает развёртывание на **Windows Server** или **Windows 10/11** (панель + SQL на той же машине) и типовую схему с **OpenVPN** на Linux — выберите подходящий раздел.

---

## 1. Системные требования

- **ОС:** Windows 10/11 или Windows Server; для OpenVPN-сервера рекомендуется Linux (Ubuntu 22.04) по документации OpenVPN.
- **RAM:** от 4 ГБ на сервер с БД и приложением.
- **ПО:** Python 3.12, Microsoft ODBC Driver 18 for SQL Server, SQL Server 2019+ (Express допустим), OpenVPN, EasyRSA 3.

---

## 2. Microsoft SQL Server

1. Установите SQL Server и **SQL Server Management Studio (SSMS)**.
2. Включите смешанную проверку подлинности (SQL + Windows), задайте пароль для `sa` или создайте отдельного пользователя БД.
3. В SSMS выполните скрипт **`database/init_database.sql`** (создаёт БД `VPN_Management` и таблицы).
4. Если база уже существовала без таблицы неудачных входов, выполните **`database/migration_002_login_attempts.sql`**.
5. (Рекомендуется для защиты/продакшена) отдельный логин приложения: **`database/grant_app_user_minimal.sql`** и переменные `DB_ODBC_*` в `.env` — см. **`docs/DB_SECURITY.md`**.

Проверка строки подключения для `.env`:

```text
DB_SERVER=localhost
DB_NAME=VPN_Management
DB_USER=sa
DB_PASSWORD=...
DB_DRIVER=ODBC Driver 18 for SQL Server
```

Для именованного инстанса: `DB_SERVER=localhost\\SQLEXPRESS`.

---

## 3. Python и приложение

```powershell
cd C:\DP
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
copy .env.example .env
# отредактируйте .env
python backend\scripts\create_admin.py
python backend\main.py
```

При ошибке **ExecutionPolicy** для активации venv:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

---

## 4. OpenVPN и EasyRSA (генерация .ovpn)

### 4.1 Linux (рекомендуется как VPN-сервер)

1. Установите пакеты: `openvpn`, `easy-rsa` (или скачайте EasyRSA 3 с GitHub).
2. Инициализация PKI (пример):

```bash
cd /etc/openvpn/easy-rsa
./easyrsa init-pki
./easyrsa build-ca nopass
./easyrsa gen-dh
./easyrsa build-server-full server nopass
openvpn --genkey secret ta.key
```

3. Создайте `server.conf` (ориентир — **`openvpn/server.conf.template`** в репозитории). Обязательно укажите:

```text
status /var/log/openvpn/openvpn-status.log
```

4. В `.env` на машине с **веб-приложением** (если она же — те же пути):

```text
OPENVPN_EASY_RSA_PATH=/etc/openvpn/easy-rsa
OPENVPN_REMOTE_HOST=203.0.113.10
OPENVPN_STATUS_LOG=/var/log/openvpn/openvpn-status.log
OPENVPN_CLIENT_CONFIGS=/etc/openvpn/client-configs
```

5. Убедитесь, что пользователь, от которого запускается **Flask** (или служба приложения), может:

   - запускать `easyrsa` в каталоге `OPENVPN_EASY_RSA_PATH`;
   - писать в `OPENVPN_CLIENT_CONFIGS`;
   - **читать** `openvpn-status.log`.

### 4.2 Windows (OpenVPN + EasyRSA)

1. Установите OpenVPN (в комплект часто входит easy-rsa).
2. Инициализируйте PKI через `EasyRSA-Start.bat` или командную строку в каталоге easy-rsa (аналогично Linux).
3. Пропишите в `.env` реальные пути, например:

```text
OPENVPN_EASY_RSA_PATH=C:\Program Files\OpenVPN\easy-rsa
OPENVPN_STATUS_LOG=C:\Program Files\OpenVPN\log\openvpn-status.log
OPENVPN_CLIENT_CONFIGS=C:\Program Files\OpenVPN\config\client-configs
OPENVPN_REMOTE_HOST=vpn.example.com
```

4. Перезапуск службы OpenVPN на Windows после добавления пользователей может потребоваться вручную; из панели вызывается `POST /api/openvpn/restart` (нужны права администратора у процесса приложения).

---

## 5. Шаблоны конфигурации

В репозитории:

- **`openvpn/client.ovpn.template`** — подставляются CA, cert, key, опционально tls-auth.
- **`openvpn/server.conf.template`** — основа для `server.conf` на Linux.

Путь к кастомному шаблону клиента: переменная **`OPENVPN_CLIENT_TEMPLATE`**.

---

## 6. Служба приложения (Windows)

Пример задачи Планировщика заданий или NSSM: рабочий каталог `C:\DP`, команда:

```text
C:\DP\.venv\Scripts\python.exe C:\DP\backend\main.py
```

Рекомендуется запуск под учётной записью с минимальными правами + отдельный пользователь для доступа к БД (не `sa` в продакшене).

---

## 7. HTTPS

Для продакшена используйте **IIS** или **nginx** как reverse proxy с TLS, проксируйте на `http://127.0.0.1:5000`. Включите в прокси заголовок `X-Forwarded-For`, чтобы фиксировались реальные IP для `LoginAttempts`.

---

## 8. Типичные проблемы

| Проблема | Решение |
|----------|---------|
| `pyodbc` не ставится | Установите **Microsoft C++ Build Tools** или используйте версию `pyodbc` с wheel (в `requirements.txt` указана 5.x). |
| Ошибка драйвера ODBC | Установите **ODBC Driver 18** и при необходимости смените `DB_DRIVER` в `.env`. |
| Создание пользователя падает | Проверьте `OPENVPN_EASY_RSA_PATH`, права на каталог, что `easyrsa build-client-full` выполняется вручную без ошибок. |
| Мониторинг пустой | Путь `OPENVPN_STATUS_LOG` должен совпадать с `status` в конфиге сервера; файл должен обновляться при подключении клиентов. |
| Клиент: `WAIT`, затем TLS за **60 сек** | Сервер часто не получает UDP: запустите **от администратора** **`openvpn/windows_firewall_allow_openvpn.ps1`**. Если не помогло — временно раскомментируйте **`disable-dco`** в шаблоне клиента (**`openvpn/client.ovpn.template`**) и пересоберите `.ovpn`. |
| Нет таблицы LoginAttempts | Выполните `migration_002_login_attempts.sql`. |

---

## 9. Дополнительно

- Руководство оператора: **`docs/USER_MANUAL.md`**
- Список API: **`docs/API_DOCUMENTATION.md`**
