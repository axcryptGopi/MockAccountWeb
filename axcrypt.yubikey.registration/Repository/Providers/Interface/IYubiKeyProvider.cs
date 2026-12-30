using axcrypt.yubikey.registration.Repository.DataModel;

namespace axcrypt.yubikey.registration.Repository.Providers.Interface
{
    public interface IYubiKeyProvider
    {
        Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default);
        Task<bool> HasActiveBusinessPlanAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<string?> GetActivePrivatePlanAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<List<byte[]>> GetCredentialIdsAsync(long userId, CancellationToken cancellationToken = default);

        Task<bool> CredentialIdExistsAsync(byte[] credentialId, CancellationToken cancellationToken = default);

        Task<UserAccountsDAO?> GetPassphraseRecordAsync(string userEmail, string thumbprint, CancellationToken cancellationToken = default);

        Task<List<string>> GetPrivateKeyCredentialIdsAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<UserAccountsDAO?> GetPrivateKeyRecordAsync(string userEmail, string credentialId, CancellationToken cancellationToken = default);

        Task<bool> AddCredentialAsync(UserYubiKeyCredentialDAO credential, UserAccountsDAO? privateKeyRecord, CancellationToken cancellationToken = default);

        Task<List<UserYubiKeyCredentialDAO>> GetActiveCredentialsAsync(long userId, CancellationToken cancellationToken = default);

        Task<UserYubiKeyCredentialDAO?> GetActiveCredentialAsync(long userId, int keyId, CancellationToken cancellationToken = default);

        Task<UserYubiKeyCredentialDAO?> GetActiveCredentialAsync(long userId, byte[] credentialId, CancellationToken cancellationToken = default);

        Task<bool> UpdateCredentialAsync(UserYubiKeyCredentialDAO credential, CancellationToken cancellationToken = default);

        Task<bool> DeleteCredentialAsync(UserYubiKeyCredentialDAO credential, string userEmail, CancellationToken cancellationToken = default);
    }
}
