namespace AxCrypt.Authenticator.Fido2.Exceptions
{
    public class PlanRequiredException : Fido2AuthException
    {
        public PlanRequiredException()
            : base("The user's plan does not allow adding a security key.")
        {
        }
    }
}
