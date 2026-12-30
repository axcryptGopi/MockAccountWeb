using axcrypt.yubikey.registration.Model;
using Fido2NetLib;

namespace axcrypt.yubikey.registration.Services.Interfaces
{
    public interface IYubiKeyService
    {
        Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<bool> CanAddKeyAsync(string userEmail, CancellationToken cancellationToken = default);

        Task<CredentialCreateOptions> GenerateRegistrationOptions(long userId, string userEmail);

        Task<RegistrationResult> CompleteRegistration(long userId, RegisterCompleteRequest request, CancellationToken cancellationToken = default);

        Task<string?> GenerateLoginOptionsAsync(long userId, string userEmail, CancellationToken cancellationToken = default);

        Task<LoginCompleteResponse?> CompleteLoginAsync(long userId, LoginCompleteRequest request, CancellationToken cancellationToken = default);

        Task<List<SecurityKeySignInResponse>> GetSignInKeysAsync(long userId, string userEmail, CancellationToken cancellationToken = default);
        Task<List<SecurityKeyResponse>> GetKeysAsync(long userId, CancellationToken cancellationToken = default);

        Task<bool> RenameKeyAsync(long userId, int keyId, string deviceName, CancellationToken cancellationToken = default);

        Task<bool> RemoveKeyAsync(long userId, int keyId, string userEmail, CancellationToken cancellationToken = default);
    }
}
