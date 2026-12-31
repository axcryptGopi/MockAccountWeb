namespace AxCrypt.Authenticator.Fido2.Exceptions
{
    // Base class for all errors thrown by this library.
    public class Fido2AuthException : Exception
    {
        public Fido2AuthException(string message)
            : base(message)
        {
        }

        public Fido2AuthException(string message, Exception innerException)
            : base(message, innerException)
        {
        }
    }
}
