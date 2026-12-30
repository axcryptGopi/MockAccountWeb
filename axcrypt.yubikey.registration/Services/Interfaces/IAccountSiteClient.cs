using System.Text.Json;

namespace axcrypt.yubikey.registration.Services.Interfaces
{
    public interface IAccountSiteClient
    {
        Task<JsonElement> GetAccountAsync(string userEmail, string thumbprint, CancellationToken cancellationToken = default);
    }
}
