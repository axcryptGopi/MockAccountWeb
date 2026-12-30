namespace axcrypt.yubikey.registration.Utility
{
    public sealed class ApprovedSecurityKeySettings
    {
        public const string SectionName = "ApprovedSecurityKeys";

        public string RejectedMessage { get; set; } = "This security key is not supported.";

        public List<SecurityKeyBrand> Brands { get; set; } = new List<SecurityKeyBrand>();
    }

    public sealed class SecurityKeyBrand
    {
        public string Name { get; set; } = string.Empty;

        public List<SecurityKeyModel> Models { get; set; } = new List<SecurityKeyModel>();

        public List<string> RootCertificates { get; set; } = new List<string>();

        public List<string> IntermediateCertificates { get; set; } = new List<string>();
    }

    public sealed class SecurityKeyModel
    {
        public string Name { get; set; } = string.Empty;

        public List<Guid> Ids { get; set; } = new List<Guid>();
    }
}
