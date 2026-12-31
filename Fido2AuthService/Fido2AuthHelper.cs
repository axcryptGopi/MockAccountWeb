using Fido2NetLib;
using Fido2NetLib.Cbor;
using Fido2NetLib.Objects;
using System.Text.Json;

namespace AxCrypt.Authenticator.Fido2
{
    internal static class Fido2AuthHelper
    {
        internal static string RegistrationCacheKey(long userId) => $"Fido2:Register:{userId}";

        internal static string LoginCacheKey(long userId) => $"Fido2:Login:{userId}";

        internal static string? TransportNames(AuthenticatorTransport[]? transports)
        {
            return transports is { Length: > 0 }
                ? string.Join(",", transports.Distinct().Select(transport => JsonSerializer.Serialize(transport).Trim('"')))
                : null;
        }

        // True when the authenticator reports hmac-secret, its name for PRF. It signs this, unlike clientExtensionResults which only the app reports.
        internal static bool SupportsPrf(byte[] attestationObject)
        {
            CborMap attestation = (CborMap)CborObject.Decode(attestationObject);
            AuthenticatorData authenticatorData = AuthenticatorData.Parse((byte[])attestation["authData"]!);
            if (!authenticatorData.HasExtensionsData)
            {
                return false;
            }

            CborMap extensions = (CborMap)CborObject.Decode(authenticatorData.Extensions.GetBytes());
            foreach (KeyValuePair<CborObject, CborObject> entry in extensions)
            {
                if (entry.Key.Type == CborType.TextString && (string)entry.Key == "hmac-secret")
                {
                    return entry.Value.Type == CborType.Boolean && (bool)entry.Value;
                }
            }

            return false;
        }
    }
}
