namespace axcrypt.yubikey.registration.Utility
{
    public static class Fido2Extensions
    {
        private const string SectionName = "Fido2";

        public static IServiceCollection AddAppFido2(this IServiceCollection services, IConfiguration configuration)
        {
            Fido2Settings settings = configuration.GetSection(SectionName).Get<Fido2Settings>() ?? new Fido2Settings();

            if (string.IsNullOrWhiteSpace(settings.RelyingPartyId) || settings.Origins.Count == 0)
            {
                throw new InvalidOperationException($"'{SectionName}:RelyingPartyId' and '{SectionName}:Origins' must be configured.");
            }

            services.AddFido2(options =>
            {
                options.RPID = settings.RelyingPartyId;
                options.RPName = settings.RelyingPartyName;
                options.Origins = new HashSet<string>(settings.Origins);
            });

            return services;
        }

        private sealed class Fido2Settings
        {
            public string RelyingPartyId { get; set; } = string.Empty;

            public string RelyingPartyName { get; set; } = "AxCrypt";

            public List<string> Origins { get; set; } = new List<string>();
        }
    }
}
