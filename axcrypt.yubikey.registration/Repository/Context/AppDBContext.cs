using axcrypt.yubikey.registration.Repository.DataModel;
using Microsoft.EntityFrameworkCore;

namespace axcrypt.yubikey.registration.Repository.Context
{
    public class AppDBContext : DbContext
    {
        public AppDBContext(DbContextOptions<AppDBContext> options) : base(options)
        {
        }

        public DbSet<UserYubiKeyCredentialDAO> UserYubiKeyCredentials { get; set; }

        public DbSet<UserDAO> Users { get; set; }

        public DbSet<UserAccountsDAO> UserAccounts { get; set; }

        public DbSet<PrivateSubscriptionDAO> PrivateSubscriptions { get; set; }

        public DbSet<BusinessSubscriptionDAO> BusinessSubscriptions { get; set; }

        public DbSet<BusinessSubscriptionIndexDAO> BusinessSubscriptionIndices { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            modelBuilder.Entity<UserDAO>()
                .ToTable("User", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<UserAccountsDAO>()
                .ToTable("UserAccounts", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<PrivateSubscriptionDAO>()
                .ToTable("PrivateSubscription", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<BusinessSubscriptionDAO>()
                .ToTable("BusinessSubscription", t => t.ExcludeFromMigrations());

            modelBuilder.Entity<BusinessSubscriptionIndexDAO>()
                .ToTable("BusinessSubscriptionIndex", t => t.ExcludeFromMigrations());
        }
    }
}