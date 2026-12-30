namespace axcrypt.yubikey.registration.Utility
{
    public static class AppleAppSiteAssociationExtensions
    {
        private const string SectionName = "Apple:AppIds";
        private const string Path = "/.well-known/apple-app-site-association";

        // Lets macOS confirm the Mac app's webcredentials Associated Domain for the RP ID.
        public static IEndpointRouteBuilder MapAppleAppSiteAssociation(this IEndpointRouteBuilder endpoints, IConfiguration configuration)
        {
            string[] appIds = configuration.GetSection(SectionName).Get<string[]>() ?? Array.Empty<string>();
            object association = new
            {
                webcredentials = new
                {
                    apps = appIds,
                },
            };

            endpoints.MapGet(Path, () => Results.Json(association, contentType: "application/json"))
                .AllowAnonymous()
                .ExcludeFromDescription();

            return endpoints;
        }
    }
}
