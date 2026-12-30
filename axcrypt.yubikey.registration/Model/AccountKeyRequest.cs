using System.ComponentModel.DataAnnotations;

namespace axcrypt.yubikey.registration.Model;

public class AccountKeyRequest
{
    [MaxLength(100)]
    public string? Thumbprint { get; set; }

    public KeyPairRequest? KeyPair { get; set; }
}

public class KeyPairRequest
{
    [MaxLength(16 * 1024), Base64String]
    public string? PrivateEncryptedPem { get; set; }
}
