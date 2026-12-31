namespace AxCrypt.Authenticator.Fido2.Contracts.Enums
{
    // Same names and order as SubscriptionLevel in AxCrypt.Api.
    public enum SubscriptionLevel
    {
        Unknown,
        DefinedByServer,
        Undisclosed,
        LegacyFree,
        Free,
        Lite,
        Premium,
        Business,
        PasswordManager,
    }
}
