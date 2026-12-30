using axcrypt.yubikey.registration.Repository.Providers.Interface;
using Microsoft.EntityFrameworkCore;

namespace axcrypt.yubikey.registration.Repository.Providers
{
    public class AccountWebProvider : IAccountWebRepo
    {
        public async Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(userEmail))
            {
                return 0;
            }

            string normalised = userEmail.Trim().ToLowerInvariant();

            return await Task.Run<long>(() =>
            {
                return 1;
            });
        }

        public async Task<bool> HasActiveBusinessPlanAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            return await Task.Run<bool>(() =>
            {
                return true;
            }); ;
        }
    }
}
