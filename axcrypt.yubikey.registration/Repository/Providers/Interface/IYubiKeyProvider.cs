using axcrypt.yubikey.registration.Repository.DataModel;
using System.Text.Json;

namespace axcrypt.yubikey.registration.Repository.Providers.Interface
{
    public interface IYubiKeyProvider
    {
        Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default);
        Task<bool> HasActiveBusinessPlanAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<string?> GetActivePrivatePlanAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<List<byte[]>> GetCredentialIdsAsync(long userId, CancellationToken cancellationToken = default);

        Task<bool> CredentialIdExistsAsync(byte[] credentialId, CancellationToken cancellationToken = default);

        Task<UserAccounts?> GetPassphraseRecordAsync(string userEmail, string thumbprint, CancellationToken cancellationToken = default);

        Task<List<string>> GetPrivateKeyCredentialIdsAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<FIDOAuthenticator?> GetPrivateKeyRecordAsync(string userEmail, string credentialId, CancellationToken cancellationToken = default);

        Task<bool> AddCredentialAsync(FIDOAuthenticator credential, CancellationToken cancellationToken = default);

        Task<List<FIDOAuthenticator>> GetActiveCredentialsAsync(long userId, CancellationToken cancellationToken = default);

        Task<FIDOAuthenticator?> GetActiveCredentialAsync(long userId, int keyId, CancellationToken cancellationToken = default);

        Task<FIDOAuthenticator?> GetActiveCredentialAsync(long userId, byte[] credentialId, CancellationToken cancellationToken = default);

        Task<bool> UpdateCredentialAsync(FIDOAuthenticator credential, CancellationToken cancellationToken = default);

        Task<bool> DeleteCredentialAsync(FIDOAuthenticator credential, string userEmail, CancellationToken cancellationToken = default);

        Task<JsonElement> GetAccountAsync(FIDOAuthenticator authenticator, string userEmail, CancellationToken cancellationToken = default);
    }
}
