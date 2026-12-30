using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace axcrypt.yubikey.registration.Migrations
{
    /// <inheritdoc />
    public partial class AddTransportsToSecurityKeyCredential : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "transports",
                table: "UserYubiKeyCredential",
                type: "character varying(50)",
                maxLength: 50,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "transports",
                table: "UserYubiKeyCredential");
        }
    }
}
