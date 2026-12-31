namespace AxCrypt.Authenticator.Fido2.Contracts.Enums
{
    // Same names and order as AccountStatus in AxCrypt.Api.
    public enum AccountStatus
    {
        Unknown,
        Unverified,
        Verified,
        Offline,
        Unauthenticated,
        DefinedByServer,
        NotFound,
        InvalidName,
    }
}
