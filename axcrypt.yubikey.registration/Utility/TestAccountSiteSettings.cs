namespace axcrypt.yubikey.registration.Utility
{
    public sealed class TestAccountSiteSettings
    {
        public const string SectionName = "TestAccountSite";

        public string BaseUrl { get; set; } = string.Empty;

        public string Email { get; set; } = string.Empty;

        public string Password { get; set; } = string.Empty;
    }
}
