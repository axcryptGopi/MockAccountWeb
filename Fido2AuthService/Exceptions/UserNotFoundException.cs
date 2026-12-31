namespace AxCrypt.Authenticator.Fido2.Exceptions
{
    public class UserNotFoundException : Fido2AuthException
    {
        public UserNotFoundException()
            : base("User not found.")
        {
        }
    }
}
