using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace axcrypt.yubikey.registration.Migrations
{
    /// <inheritdoc />
    public partial class AddPrfToSecurityKeyCredential : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "prfenabled",
                table: "UserYubiKeyCredential",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<byte[]>(
                name: "prfsalt",
                table: "UserYubiKeyCredential",
                type: "bytea",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "prfenabled",
                table: "UserYubiKeyCredential");

            migrationBuilder.DropColumn(
                name: "prfsalt",
                table: "UserYubiKeyCredential");
        }
    }
}
