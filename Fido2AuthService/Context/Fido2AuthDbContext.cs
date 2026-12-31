using AxCrypt.Authenticator.Fido2.Models;
using AxCrypt.Authenticator.Fido2.Models.Enums;
using Microsoft.EntityFrameworkCore;

namespace AxCrypt.Authenticator.Fido2.Context
{
    public class Fido2AuthDbContext : DbContext
    {
        public Fido2AuthDbContext(DbContextOptions<Fido2AuthDbContext> options) : base(options)
        {
        }

        public DbSet<FIDOAuthenticator> FIDOAuthenticators { get; set; }

        public DbSet<FIDOAuthenticatorType> FIDOAuthenticatorTypes { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            modelBuilder.Entity<FIDOAuthenticatorType>(type =>
            {
                type.HasIndex(x => x.Name).IsUnique();
                type.HasData(new FIDOAuthenticatorType
                {
                    Id = FIDOAuthenticatorTypeId.YubiKey,
                    Name = "YubiKey",
                    Created = new DateTime(2026, 12, 30, 0, 0, 0, DateTimeKind.Utc)
                });
            });

            modelBuilder.Entity<FIDOAuthenticator>(authenticator =>
            {
                authenticator.HasIndex(x => x.CredentialId).IsUnique();
                authenticator.HasIndex(x => x.UserId).HasFilter("deleted IS NULL");
                authenticator.HasOne<FIDOAuthenticatorType>()
                    .WithMany()
                    .HasForeignKey(x => x.TypeId)
                    .OnDelete(DeleteBehavior.Restrict);
            });
        }
    }
}
