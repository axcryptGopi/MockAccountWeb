using AxCrypt.Authenticator.Fido2.Contracts.Enums;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AxCrypt.Authenticator.Fido2.Contracts
{
    // The JSON format of UserAccount in AxCrypt.Api, which the app reads.
    public class UserAccount
    {
        [JsonPropertyName("keys")]
        public List<AccountKey> AccountKeys { get; set; } = new List<AccountKey>();

        [JsonPropertyName("user")]
        public string UserName { get; set; } = string.Empty;

        [JsonConverter(typeof(JsonStringEnumConverter<SubscriptionLevel>))]
        [JsonPropertyName("level")]
        public SubscriptionLevel SubscriptionLevel { get; set; }

        [JsonPropertyName("expiration")]
        public DateTime LevelExpiration { get; set; }

        // 0 = none, 1 = AxCryptTrial.
        [JsonPropertyName("offers")]
        public int Offers { get; set; }

        [JsonConverter(typeof(JsonStringEnumConverter<AccountStatus>))]
        [JsonPropertyName("status")]
        public AccountStatus AccountStatus { get; set; }

        [JsonPropertyName("tag")]
        public string Tag { get; set; } = string.Empty;

        [JsonPropertyName("signature")]
        public string Signature { get; set; } = string.Empty;

        [JsonPropertyName("canTryAppStorePremiumTrial")]
        public bool CanTryAppStorePremiumTrial { get; set; }

        [JsonPropertyName("canTryPlayStorePremiumTrial")]
        public bool CanTryPlayStorePremiumTrial { get; set; }

        [JsonPropertyName("activeSubscriptionFromAppStore")]
        public bool ActiveSubscriptionFromAppStore { get; set; }

        [JsonPropertyName("activeSubscriptionFromPlayStore")]
        public bool ActiveSubscriptionFromPlayStore { get; set; }

        [JsonPropertyName("isMasterKeyEnabled")]
        public bool IsMasterKeyEnabled { get; set; }

        [JsonPropertyName("masterKey")]
        public JsonElement? MasterKeyPair { get; set; }

        [JsonPropertyName("groupMasterKeys")]
        public List<JsonElement> GroupMasterKeyPairs { get; set; } = new List<JsonElement>();

        [JsonPropertyName("businessAdmin")]
        public bool BusinessAdmin { get; set; }

        [JsonPropertyName("hadAnyPaidSubscription")]
        public bool HadAnyPaidSubscription { get; set; }

        [JsonPropertyName("isTwoFactorEnabled")]
        public bool IsTwoFactorEnabled { get; set; }

        [JsonPropertyName("twoFactorAuthInfo")]
        public JsonElement? TwoFactorAuthInfo { get; set; }

        [JsonPropertyName("isMultiFactorEnabled")]
        public bool IsMultiFactorEnabled { get; set; }

        [JsonPropertyName("multiFactorAuthInfo")]
        public JsonElement? MultiFactorAuthInfo { get; set; }

        [JsonPropertyName("signupfrom")]
        public string SignUpFrom { get; set; } = string.Empty;

        [JsonPropertyName("registeredUtc")]
        public DateTime? RegisteredUtc { get; set; }

        [JsonPropertyName("registrationSignature")]
        public string RegistrationSignature { get; set; } = string.Empty;

        [JsonPropertyName("istrialactive")]
        public bool IsTrialActive { get; set; }
    }
}
