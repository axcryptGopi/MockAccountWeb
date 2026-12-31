namespace AxCrypt.Authenticator.Fido2.Contracts.Enums
{
    // Sent as a number. Same names and order as PrivateKeyStatus in AxCrypt.Api.
    public enum PrivateKeyStatus
    {
        None,
        PassphraseKnown,
        PassphraseUnknown,
        Empty,
    }
}
