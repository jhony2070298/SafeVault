-- database.sql — SafeVault (MySQL 8+)
-- Esquema endurecido: restricciones NOT NULL / UNIQUE / CHECK como segunda línea
-- de defensa además de la validación en la aplicación.

CREATE TABLE Users (
    UserID              INT PRIMARY KEY AUTO_INCREMENT,
    Username            VARCHAR(100) NOT NULL,
    Email               VARCHAR(100) NOT NULL,
    -- Actividad 2: autenticación. Sólo se guarda el hash bcrypt (60 caracteres),
    -- nunca la contraseña en claro. VARCHAR(255) deja margen para migrar a Argon2.
    PasswordHash        VARCHAR(255) NOT NULL,
    -- Actividad 2: autorización basada en roles (RBAC).
    Role                VARCHAR(20)  NOT NULL DEFAULT 'user',
    -- Protección contra fuerza bruta: bloqueo temporal tras varios fallos.
    FailedLoginAttempts INT          NOT NULL DEFAULT 0,
    LockoutEndUtc       DATETIME     NULL,
    CONSTRAINT UQ_Users_Username UNIQUE (Username),
    CONSTRAINT UQ_Users_Email    UNIQUE (Email),
    -- Actividad 3 [SV-02]: los nombres se guardan en minúsculas (forma canónica) para que
    -- "Alice" no pueda registrarse como cuenta distinta de "alice".
    CONSTRAINT CK_Users_Username CHECK (REGEXP_LIKE(Username, '^[a-z0-9_.-]{3,50}$', 'c')),  -- 'c' = distingue mayúsculas
    CONSTRAINT CK_Users_Email    CHECK (CHAR_LENGTH(Email) BETWEEN 6 AND 100),
    CONSTRAINT CK_Users_Role     CHECK (Role IN ('admin', 'user'))
);

-- Principio de mínimo privilegio: la aplicación NO se conecta como root.
-- CREATE USER 'safevault_app'@'%' IDENTIFIED BY '<secreto en gestor de secretos>';
-- GRANT SELECT, INSERT, UPDATE ON safevault.Users TO 'safevault_app'@'%';

-- Consultas parametrizadas que usa la aplicación (ver src/SafeVault/Data/UserRepository.cs).
-- Los valores NUNCA se concatenan: viajan como parámetros (@Username, @Email...).
--   INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@Username, @Email, @PasswordHash, @Role);
--   SELECT UserID, Username, Email, Role FROM Users WHERE Username = @Username;
--   SELECT UserID, Username, Email, Role, PasswordHash, FailedLoginAttempts, LockoutEndUtc FROM Users WHERE Username = @Username;
--   UPDATE Users SET FailedLoginAttempts = 0, LockoutEndUtc = NULL WHERE UserID = @UserId;   -- login correcto
--   -- [SV-04] intento fallido: incremento ATÓMICO (LockoutEndUtc primero: MySQL evalúa el SET de izquierda a derecha)
--   UPDATE Users SET
--       LockoutEndUtc = CASE WHEN FailedLoginAttempts + 1 >= @Max THEN @LockoutEnd ELSE LockoutEndUtc END,
--       FailedLoginAttempts = CASE WHEN FailedLoginAttempts + 1 >= @Max THEN 0 ELSE FailedLoginAttempts + 1 END
--   WHERE UserID = @UserId;
--   UPDATE Users SET Role = @Role WHERE UserID = @UserId;
--   SELECT UserID, Username, Email, Role FROM Users WHERE Username LIKE @Pattern ESCAPE '!' ORDER BY Username LIMIT @Limit;

-- Migración Actividad 3 [SV-02] para bases de datos existentes:
-- 1) Detectar colisiones antes de migrar:
--    SELECT LOWER(Username), COUNT(*) FROM Users GROUP BY LOWER(Username) HAVING COUNT(*) > 1;
-- 2) Resolverlas manualmente y luego canonicalizar:
--    UPDATE Users SET Username = LOWER(Username);
