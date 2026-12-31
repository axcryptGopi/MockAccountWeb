using AxCrypt.Authenticator.Fido2.Contracts;

namespace AxCrypt.Authenticator.Fido2
{
    public interface IAccountWeb
    {
        // Returns 0 when there is no user with this email.
        Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default);

        // Whether the user's plan allows adding a security key.
        Task<bool> CanAddKeyAsync(long userId, CancellationToken cancellationToken = default);

        // The account data the app needs after signing in. The library sets UserName and AccountKeys itself.
        Task<UserAccount> GetAccountAsync(long userId, CancellationToken cancellationToken = default);
    }
}
