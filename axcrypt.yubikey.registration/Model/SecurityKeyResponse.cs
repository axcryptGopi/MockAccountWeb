namespace axcrypt.yubikey.registration.Model;

public class SecurityKeyResponse
{
    public int Id { get; set; }

    // Base64url; links the key to its PRF-encrypted private key record in UserAccounts.
    public string CredentialId { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string Model { get; set; } = string.Empty;

    public DateTime AddedUtc { get; set; }

    public DateTime? LastUsedUtc { get; set; }

    public bool PrfEnabled { get; set; }
}
