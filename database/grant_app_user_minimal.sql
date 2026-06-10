/*
  Ограниченный пользователь для приложения VPN Management (принцип наименьших привилегий).
  Выполните в SSMS от имени администратора сервера (создание LOGIN — в контексте master).

  Перед запуском замените:
    - пароль в CREATE LOGIN
    - при необходимости имя логина VpnManagementApp

  После выполнения укажите в .env:
    DB_USER=VpnManagementApp
    DB_PASSWORD=<тот же пароль>
*/

USE master;
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'VpnManagementApp')
BEGIN
    CREATE LOGIN [VpnManagementApp] WITH PASSWORD = N'ChangeThis_Strong!9', CHECK_POLICY = ON;
END
GO

USE VPN_Management;
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'VpnManagementApp')
BEGIN
    CREATE USER [VpnManagementApp] FOR LOGIN [VpnManagementApp];
END
GO

IF IS_ROLEMEMBER('db_datareader', 'VpnManagementApp') = 0
    ALTER ROLE db_datareader ADD MEMBER [VpnManagementApp];
IF IS_ROLEMEMBER('db_datawriter', 'VpnManagementApp') = 0
    ALTER ROLE db_datawriter ADD MEMBER [VpnManagementApp];
GO

/* Миграции в коде (ensure_totp_columns) могут делать ALTER TABLE dbo.Users — без этого права старт упадёт. */
IF NOT EXISTS (
    SELECT 1 FROM sys.database_permissions dp
    JOIN sys.objects o ON dp.major_id = o.object_id
    WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'VpnManagementApp')
      AND o.name = N'Users' AND dp.permission_name = N'ALTER'
)
    GRANT ALTER ON OBJECT::dbo.Users TO [VpnManagementApp];
GO
