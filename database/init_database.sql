IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = 'VPN_Management')
BEGIN
    CREATE DATABASE VPN_Management;
END
GO

USE VPN_Management;
GO

IF OBJECT_ID('dbo.ConnectionLogs', 'U') IS NOT NULL DROP TABLE dbo.ConnectionLogs;
IF OBJECT_ID('dbo.SecurityEvents', 'U') IS NOT NULL DROP TABLE dbo.SecurityEvents;
IF OBJECT_ID('dbo.LoginAttempts', 'U') IS NOT NULL DROP TABLE dbo.LoginAttempts;
IF OBJECT_ID('dbo.Users', 'U') IS NOT NULL DROP TABLE dbo.Users;
IF OBJECT_ID('dbo.Settings', 'U') IS NOT NULL DROP TABLE dbo.Settings;
GO

CREATE TABLE Users (
    user_id INT PRIMARY KEY IDENTITY(1,1),
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100),
    password_hash VARCHAR(255),
    vpn_certificate_path VARCHAR(255),
    is_active BIT DEFAULT 1,
    created_at DATETIME DEFAULT GETDATE(),
    updated_at DATETIME,
    last_login DATETIME,
    role VARCHAR(20) DEFAULT 'user',
    totp_secret NVARCHAR(128) NULL,
    totp_enabled BIT NOT NULL DEFAULT 0
);

CREATE INDEX IX_Users_Email ON Users(email);

CREATE TABLE ConnectionLogs (
    log_id INT PRIMARY KEY IDENTITY(1,1),
    user_id INT FOREIGN KEY REFERENCES Users(user_id),
    connection_time DATETIME NOT NULL,
    disconnection_time DATETIME,
    ip_address VARCHAR(45),
    vpn_ip_address VARCHAR(45),
    bytes_sent BIGINT DEFAULT 0,
    bytes_received BIGINT DEFAULT 0,
    status VARCHAR(20),
    connection_duration INT
);

CREATE INDEX IX_ConnectionLogs_ConnectionTime ON ConnectionLogs(connection_time);
CREATE INDEX IX_ConnectionLogs_Status ON ConnectionLogs(status);

CREATE TABLE SecurityEvents (
    event_id INT PRIMARY KEY IDENTITY(1,1),
    user_id INT FOREIGN KEY REFERENCES Users(user_id),
    event_type VARCHAR(50),
    severity VARCHAR(20),
    description TEXT,
    ip_address VARCHAR(45),
    event_time DATETIME DEFAULT GETDATE(),
    is_read BIT DEFAULT 0
);

CREATE INDEX IX_SecurityEvents_EventType ON SecurityEvents(event_type);
CREATE INDEX IX_SecurityEvents_Severity ON SecurityEvents(severity);
CREATE INDEX IX_SecurityEvents_EventTime ON SecurityEvents(event_time);

CREATE TABLE LoginAttempts (
    attempt_id INT PRIMARY KEY IDENTITY(1,1),
    ip_address VARCHAR(45) NOT NULL,
    username VARCHAR(100) NULL,
    attempt_time DATETIME NOT NULL DEFAULT GETDATE()
);

CREATE INDEX IX_LoginAttempts_Time ON LoginAttempts(attempt_time);
CREATE INDEX IX_LoginAttempts_IP ON LoginAttempts(ip_address);

CREATE TABLE Settings (
    setting_id INT PRIMARY KEY IDENTITY(1,1),
    setting_name VARCHAR(100) UNIQUE,
    setting_value TEXT,
    description TEXT,
    updated_at DATETIME DEFAULT GETDATE()
);

INSERT INTO Settings (setting_name, setting_value, description) VALUES
('max_simultaneous_connections', '3', 'Maximum simultaneous VPN connections'),
('night_hours_start', '23', 'Start of night monitoring window'),
('night_hours_end', '6', 'End of night monitoring window'),
('max_traffic_gb_per_session', '10', 'Traffic threshold in GB per session'),
('failed_login_threshold', '5', 'Failed login threshold'),
('certificate_expiry_warning_days', '7', 'Certificate warning threshold');

-- Default web admin (change password after first login)
-- Password: admin123
INSERT INTO Users (username, email, password_hash, role, is_active) VALUES
(
    'admin',
    'admin@example.com',
    '$2b$12$Vbd8AUVlwuIFoCru8aanN.IYpkjruhDATdaLIPUBgZdA0X.VSj4Ka',
    'admin',
    1
);
GO
