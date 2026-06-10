-- Добавить таблицу неудачных попыток входа (если БД уже создана без неё)
USE VPN_Management;
GO

IF OBJECT_ID('dbo.LoginAttempts', 'U') IS NULL
BEGIN
    CREATE TABLE LoginAttempts (
        attempt_id INT PRIMARY KEY IDENTITY(1,1),
        ip_address VARCHAR(45) NOT NULL,
        username VARCHAR(100) NULL,
        attempt_time DATETIME NOT NULL DEFAULT GETDATE()
    );
    CREATE INDEX IX_LoginAttempts_Time ON LoginAttempts(attempt_time);
    CREATE INDEX IX_LoginAttempts_IP ON LoginAttempts(ip_address);
END
GO
