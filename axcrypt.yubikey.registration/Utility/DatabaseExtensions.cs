using AxCrypt.Authenticator.Fido2.Context;
using Microsoft.EntityFrameworkCore;

namespace axcrypt.yubikey.registration.Utility
{
    public static class DatabaseExtensions
    {
        public static IServiceCollection AddAppDatabase(
            this IServiceCollection services, IConfiguration configuration)
        {
            string connectionString =
                configuration.GetConnectionString("Fido2AuthDb")
                ?? throw new InvalidOperationException("Connection string 'Fido2AuthDb' is missing.");

            // No migrations: the tables are changed by hand, and the library's Models must match them.
            services.AddDbContextPool<Fido2AuthDbContext>(options => UseAppNpgsql(options, connectionString));

            return services;
        }

        private static void UseAppNpgsql(DbContextOptionsBuilder options, string connectionString)
        {
            options.UseNpgsql(connectionString, npgsql =>
                npgsql.EnableRetryOnFailure(
                    maxRetryCount: 3,
                    maxRetryDelay: TimeSpan.FromSeconds(2),
                    errorCodesToAdd: null));
        }
    }
}