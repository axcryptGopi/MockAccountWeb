using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace axcrypt.yubikey.registration.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "UserYubiKeyCredential",
                columns: table => new
                {
                    id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    userid = table.Column<long>(type: "bigint", nullable: false),
                    credentialid = table.Column<byte[]>(type: "bytea", nullable: false),
                    publickey = table.Column<byte[]>(type: "bytea", nullable: false),
                    signcount = table.Column<long>(type: "bigint", nullable: false),
                    devicename = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    aaguid = table.Column<Guid>(type: "uuid", nullable: false),
                    lastused_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    created = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    updated = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    deleted = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UserYubiKeyCredential", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_UserYubiKeyCredential_credentialid",
                table: "UserYubiKeyCredential",
                column: "credentialid",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_UserYubiKeyCredential_userid",
                table: "UserYubiKeyCredential",
                column: "userid");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "UserYubiKeyCredential");
        }
    }
}
