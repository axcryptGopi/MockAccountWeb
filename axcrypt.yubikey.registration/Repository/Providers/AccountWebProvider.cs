using axcrypt.yubikey.registration.Repository.DataModel;
using axcrypt.yubikey.registration.Repository.Providers.Interface;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;

namespace axcrypt.yubikey.registration.Repository.Providers
{
    public class AccountWebProvider : IAccountWebRepo
    {
        public Task<JsonElement> GetAccountAsync(FIDOAuthenticator authenticator, string userEmail, CancellationToken cancellationToken = default)
        {


            return Task.Run<JsonElement>(() =>
            {
                object[] keys =  new object[]
                {
                    new
                    {
                        user = userEmail,
                        thumbprint = "",
                        keypair = new { @public = authenticator.PublicKey, @private = authenticator.PrivateKey },
                        timestamp = "",
                        keypair_status = "Verified",
                        userkeypairstatus = "Verified"
                    }
                };

                return JsonSerializer.SerializeToElement(new
                {
                    keys,
                    user = userEmail.Trim(),
                    level = "Premium",
                    expiration = DateTime.UtcNow.AddYears(1),
                    offers = 0,
                    status = "Verified",
                    tag = "",
                    signature = "",
                    canTryAppStorePremiumTrial = false,
                    canTryPlayStorePremiumTrial = false,
                    activeSubscriptionFromAppStore = false,
                    activeSubscriptionFromPlayStore = false,
                    isMasterKeyEnabled = false,
                    masterKey = (object?)null,
                    groupMasterKeys = Array.Empty<object>(),
                    businessAdmin = false,
                    hadAnyPaidSubscription = true,
                    isTwoFactorEnabled = false,
                    twoFactorAuthInfo = (object?)null,
                    isMultiFactorEnabled = false,
                    multiFactorAuthInfo = (object?)null,
                    signupfrom = "",
                    registeredUtc = (DateTime?)null,
                    registrationSignature = "",
                    istrialactive = false
                });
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

        public async Task<bool> HasActiveBusinessPlanAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            return await Task.Run<bool>(() =>
            {
                return true;
            }); ;
        }
    }
}
