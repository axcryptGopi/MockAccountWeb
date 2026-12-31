namespace AxCrypt.Authenticator.Fido2.Contracts;

public class SecurityKeySignInResponse
{
    public string RpId { get; set; } = string.Empty;

    public byte[] CredentialId { get; set; } = Array.Empty<byte>();

    public byte[] PrfSalt { get; set; } = Array.Empty<byte>();

    public AccountKeyResponse AccountKey { get; set; } = new AccountKeyResponse();
}
