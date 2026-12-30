using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace axcrypt.yubikey.registration.Migrations
{
    /// <inheritdoc />
    public partial class CreateFIDOAuthenticator : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "FIDOAuthenticatorType",
                columns: table => new
                {
                    id = table.Column<int>(type: "integer", nullable: false),
                    name = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    created = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    updated = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    deleted = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_FIDOAuthenticatorType", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "FIDOAuthenticator",
                columns: table => new
                {
                    id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    userid = table.Column<long>(type: "bigint", nullable: false),
                    typeid = table.Column<int>(type: "integer", nullable: false),
                    credentialid = table.Column<byte[]>(type: "bytea", nullable: false),
                    publickey = table.Column<byte[]>(type: "bytea", nullable: false),
                    signcount = table.Column<long>(type: "bigint", nullable: false),
                    prfsalt = table.Column<byte[]>(type: "bytea", nullable: true),
                    privatekey = table.Column<byte[]>(type: "bytea", nullable: true),
                    aaguid = table.Column<Guid>(type: "uuid", nullable: false),
                    devicename = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    transports = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    lastused_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    created = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    updated = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    deleted = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_FIDOAuthenticator", x => x.id);
                    table.ForeignKey(
                        name: "FK_FIDOAuthenticator_FIDOAuthenticatorType_typeid",
                        column: x => x.typeid,
                        principalTable: "FIDOAuthenticatorType",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.InsertData(
                table: "FIDOAuthenticatorType",
                columns: new[] { "id", "created", "deleted", "name", "updated" },
                values: new object[] { 1, new DateTime(2026, 12, 30, 0, 0, 0, 0, DateTimeKind.Utc), null, "YubiKey", null });

            migrationBuilder.CreateIndex(
                name: "IX_FIDOAuthenticator_credentialid",
                table: "FIDOAuthenticator",
                column: "credentialid",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_FIDOAuthenticator_typeid",
                table: "FIDOAuthenticator",
                column: "typeid");

            migrationBuilder.CreateIndex(
                name: "IX_FIDOAuthenticator_userid",
                table: "FIDOAuthenticator",
                column: "userid",
                filter: "deleted IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_FIDOAuthenticatorType_name",
                table: "FIDOAuthenticatorType",
                column: "name",
                unique: true);

            // Copies the keys from the table this one replaces, then each key's encrypted private key from UserAccounts.
            // The old table and the UserAccounts records are kept.
            migrationBuilder.Sql("""
                DO $copy$
                BEGIN
                    IF to_regclass('"UserYubiKeyCredential"') IS NOT NULL THEN
                        INSERT INTO "FIDOAuthenticator"
                            (id, userid, typeid, credentialid, publickey, signcount, prfsalt, aaguid, devicename, transports, lastused_utc, created, updated, deleted)
                        SELECT id, userid, 1, credentialid, publickey, signcount, CASE WHEN prfenabled THEN prfsalt END, aaguid, COALESCE(devicename, ''), transports, lastused_utc, created, updated, deleted
                        FROM "UserYubiKeyCredential";

                        PERFORM setval(pg_get_serial_sequence('"FIDOAuthenticator"', 'id'), GREATEST((SELECT MAX(id) FROM "FIDOAuthenticator"), 1), EXISTS (SELECT 1 FROM "FIDOAuthenticator"));
                    END IF;

                    IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('"UserAccounts"') AND attname = 'credentialid' AND NOT attisdropped) THEN
                        -- UserAccounts has the credential id as base64url text.
                        UPDATE "FIDOAuthenticator" f
                        SET privatekey = (
                            SELECT a.privatekey
                            FROM "UserAccounts" a
                            WHERE a.credentialid = translate(encode(f.credentialid, 'base64'), E'+/=\n', '-_')
                                AND a.privatekey IS NOT NULL
                                AND a.deleted IS NULL
                            ORDER BY a.created DESC, a.id DESC
                            LIMIT 1)
                        WHERE f.deleted IS NULL AND f.prfsalt IS NOT NULL;
                    END IF;
                END
                $copy$;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "FIDOAuthenticator");

            migrationBuilder.DropTable(
                name: "FIDOAuthenticatorType");
        }
    }
}
