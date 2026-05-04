-- Добавление 2FA (TOTP) для существующей БД VPN_Management
USE VPN_Management;
GO

IF COL_LENGTH('dbo.Users', 'totp_secret') IS NULL
BEGIN
    ALTER TABLE dbo.Users ADD totp_secret NVARCHAR(128) NULL;
END
GO

IF COL_LENGTH('dbo.Users', 'totp_enabled') IS NULL
BEGIN
    ALTER TABLE dbo.Users ADD totp_enabled BIT NOT NULL DEFAULT 0;
END
GO
