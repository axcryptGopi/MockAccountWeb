using System.Text.Json;

namespace axcrypt.yubikey.registration.Model;

public class LoginCompleteResponse
{
    public string CredentialId { get; set; } = string.Empty;

    public AccountKeyResponse AccountKey { get; set; } = new AccountKeyResponse();

    public JsonElement Account { get; set; }
}

public class AccountKeyResponse
{
    public string User { get; set; } = string.Empty;

    public string Thumbprint { get; set; } = string.Empty;

    public KeyPairResponse KeyPair { get; set; } = new KeyPairResponse();

    public DateTime Timestamp { get; set; }

    public int Status { get; set; }
}

public class KeyPairResponse
{
    public string PublicPem { get; set; } = string.Empty;

    public string PrivateEncryptedPem { get; set; } = string.Empty;
}
