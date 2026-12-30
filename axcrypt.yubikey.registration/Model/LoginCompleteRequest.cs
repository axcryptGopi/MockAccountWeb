using Fido2NetLib;
using System.ComponentModel.DataAnnotations;

namespace axcrypt.yubikey.registration.Model;

public class LoginCompleteRequest : IValidatableObject
{
    [Required, EmailAddress]
    public string UserEmail { get; set; } = string.Empty;

    public AuthenticatorAssertionRawResponse Assertion { get; set; } = null!;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!IsComplete(Assertion))
        {
            yield return new ValidationResult("Assertion is incomplete.", new[] { nameof(Assertion) });
        }
    }

    private static bool IsComplete(AuthenticatorAssertionRawResponse? assertion) => assertion is
    {
        RawId.Length: > 0,
        Response:
        {
            AuthenticatorData.Length: > 0,
            Signature.Length: > 0,
            ClientDataJson.Length: > 0
        }
    };
}
