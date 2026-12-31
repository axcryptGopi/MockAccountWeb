namespace AxCrypt.Authenticator.Fido2.Contracts;

public class LoginCompleteResponse
{
    public string CredentialId { get; set; } = string.Empty;

    public AccountKeyResponse AccountKey { get; set; } = new AccountKeyResponse();

    public UserAccount Account { get; set; } = new UserAccount();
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
