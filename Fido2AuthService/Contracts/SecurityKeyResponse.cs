namespace AxCrypt.Authenticator.Fido2.Contracts;

public class SecurityKeyResponse
{
    public int Id { get; set; }

    // Base64url.
    public string CredentialId { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string Model { get; set; } = string.Empty;

    public DateTime AddedUtc { get; set; }

    public DateTime? LastUsedUtc { get; set; }

    public bool PrfEnabled { get; set; }
}
