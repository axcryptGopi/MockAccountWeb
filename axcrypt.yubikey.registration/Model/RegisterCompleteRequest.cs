using Fido2NetLib;
using System.ComponentModel.DataAnnotations;

namespace axcrypt.yubikey.registration.Model;

public class RegisterCompleteRequest : IValidatableObject
{
    [Required, EmailAddress]
    public string UserEmail { get; set; } = string.Empty;

    [Required, MaxLength(100)]
    public string DeviceName { get; set; } = string.Empty;

    public AuthenticatorAttestationRawResponse Attestation { get; set; } = null!;

    public AccountKeyRequest? AccountKey { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!IsComplete(Attestation))
        {
            yield return new ValidationResult("Attestation is incomplete.", new[] { nameof(Attestation) });
        }

        bool hasPrivateKey = !string.IsNullOrEmpty(AccountKey?.KeyPair?.PrivateEncryptedPem);
        bool hasThumbprint = !string.IsNullOrWhiteSpace(AccountKey?.Thumbprint);
        if (hasPrivateKey != hasThumbprint)
        {
            yield return new ValidationResult("The account key must have both a private key and a thumbprint.", new[] { nameof(AccountKey) });
        }
    }

    private static bool IsComplete(AuthenticatorAttestationRawResponse? attestation) => attestation is
    {
        RawId.Length: > 0,
        Response:
        {
            AttestationObject.Length: > 0,
            ClientDataJson.Length: > 0
        }
    };
}