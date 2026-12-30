namespace axcrypt.yubikey.registration.Services.Implementations
{
    public class AccountSiteException : Exception
    {
        public AccountSiteException(string message, Exception? innerException = null)
            : base(message, innerException)
        {
        }
    }
}
