-- Removes only the fake user made by add-fake-user.sql.

DO $fake$
DECLARE
    fake_ids bigint[];
BEGIN
    SELECT array_agg(id) INTO fake_ids FROM "User" WHERE useremail = 'yubikey.test@example.com';

    DELETE FROM "UserAccounts" WHERE "user" = 'yubikey.test@example.com';
    DELETE FROM "UserInfo" WHERE userid = ANY(fake_ids);
    DELETE FROM "UserAccountActivity" WHERE userid = ANY(fake_ids);
    IF to_regclass('"FIDOAuthenticator"') IS NOT NULL THEN
        DELETE FROM "FIDOAuthenticator" WHERE userid = ANY(fake_ids);
    END IF;
    IF to_regclass('"UserYubiKeyCredential"') IS NOT NULL THEN
        DELETE FROM "UserYubiKeyCredential" WHERE userid = ANY(fake_ids);
    END IF;
    DELETE FROM "User" WHERE id = ANY(fake_ids);
END
$fake$;
