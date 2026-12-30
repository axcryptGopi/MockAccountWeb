using axcrypt.yubikey.registration.Repository.Context;
using Microsoft.EntityFrameworkCore;

namespace axcrypt.yubikey.registration.Utility
{
    public static class DatabaseExtensions
    {
        public static IServiceCollection AddAppDatabase(
            this IServiceCollection services, IConfiguration configuration)
        {
            string connectionString =
                configuration.GetConnectionString("YubiKeyDb")
                ?? throw new InvalidOperationException("Connection string 'YubiKeyDb' is missing.");

            services.AddDbContextPool<AppDBContext>(options =>
                options.UseNpgsql(connectionString, npgsql =>
                    npgsql.EnableRetryOnFailure(
                        maxRetryCount: 3,
                        maxRetryDelay: TimeSpan.FromSeconds(2),
                        errorCodesToAdd: null)));

            return services;
        }
    }
}