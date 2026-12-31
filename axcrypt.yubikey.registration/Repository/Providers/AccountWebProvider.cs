using AxCrypt.Authenticator.Fido2;
using AxCrypt.Authenticator.Fido2.Contracts;
using AxCrypt.Authenticator.Fido2.Contracts.Enums;
using Microsoft.EntityFrameworkCore;

namespace axcrypt.yubikey.registration.Repository.Providers
{
    public class AccountWebProvider : IAccountWeb
    {
        public Task<UserAccount> GetAccountAsync(long userId, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(new UserAccount
            {
                SubscriptionLevel = SubscriptionLevel.Premium,
                LevelExpiration = DateTime.UtcNow.AddYears(1),
                AccountStatus = AccountStatus.Verified,
                HadAnyPaidSubscription = true
            });
        }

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

        // Adding a key needs a Premium or Business plan. The mock allows everyone.
        public async Task<bool> CanAddKeyAsync(long userId, CancellationToken cancellationToken = default)
        {
            return await Task.Run<bool>(() =>
            {
                return true;
            }); ;
        }
    }
}
