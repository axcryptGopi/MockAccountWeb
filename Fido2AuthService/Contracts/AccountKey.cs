using AxCrypt.Authenticator.Fido2.Contracts.Enums;
using System.Text.Json.Serialization;

namespace AxCrypt.Authenticator.Fido2.Contracts
{
    // The JSON format of AccountKey in AxCrypt.Api.
    public class AccountKey
    {
        [JsonPropertyName("user")]
        public string User { get; set; } = string.Empty;

        [JsonPropertyName("thumbprint")]
        public string Thumbprint { get; set; } = string.Empty;

        [JsonPropertyName("keypair")]
        public KeyPair KeyPair { get; set; } = new KeyPair();

        [JsonPropertyName("timestamp")]
        public DateTime Timestamp { get; set; }

        [JsonPropertyName("keypair_status")]
        public PrivateKeyStatus Status { get; set; }

        [JsonPropertyName("userkeypairstatus")]
        public PrivateKeyStatus UserKeyPairStatus { get; set; }
    }

    public class KeyPair
    {
        [JsonPropertyName("public")]
        public string PublicPem { get; set; } = string.Empty;

        // Base64. Always encrypted.
        [JsonPropertyName("private")]
        public string PrivateEncryptedPem { get; set; } = string.Empty;
    }
}
