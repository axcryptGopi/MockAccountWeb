using axcrypt.yubikey.registration.Repository.DataModel;
using Microsoft.EntityFrameworkCore;

namespace axcrypt.yubikey.registration.Repository.Context
{
    public class AppDBContext : DbContext
    {
        public AppDBContext(DbContextOptions<AppDBContext> options) : base(options)
        {
        }

        public DbSet<FIDOAuthenticator> FIDOAuthenticators { get; set; }

        public DbSet<FIDOAuthenticatorType> FIDOAuthenticatorTypes { get; set; }

        public DbSet<User> Users { get; set; }

        public DbSet<UserAccounts> UserAccounts { get; set; }

        public DbSet<PrivateSubscription> PrivateSubscriptions { get; set; }

        public DbSet<BusinessSubscription> BusinessSubscriptions { get; set; }

        public DbSet<BusinessSubscriptionIndex> BusinessSubscriptionIndices { get; set; }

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
                    Created = new DateTime(2026, 12, 30, 0, 0, 0, DateTimeKind.Utc),
                    Updated = null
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

            modelBuilder.Entity<User>()
                .ToTable("User", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<UserAccounts>()
                .ToTable("UserAccounts", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<PrivateSubscription>()
                .ToTable("PrivateSubscription", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<BusinessSubscription>()
                .ToTable("BusinessSubscription", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<BusinessSubscriptionIndex>()
                .ToTable("BusinessSubscriptionIndex", t => t.ExcludeFromMigrations());
        }
    }
}