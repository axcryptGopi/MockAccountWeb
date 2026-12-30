using axcrypt.yubikey.registration.Services.Interfaces;
using axcrypt.yubikey.registration.Utility;
using Microsoft.Extensions.Options;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace axcrypt.yubikey.registration.Services.Implementations
{
    public class TestAccountSiteClient : IAccountSiteClient
    {
        private readonly HttpClient _httpClient;
        private readonly TestAccountSiteSettings _settings;
        private readonly IHostEnvironment _environment;

        public TestAccountSiteClient(HttpClient httpClient, IOptions<TestAccountSiteSettings> settings, IHostEnvironment environment)
        {
            _httpClient = httpClient;
            _settings = settings.Value;
            _environment = environment;
        }

        public async Task<JsonElement> GetAccountAsync(string userEmail, string thumbprint, CancellationToken cancellationToken = default)
        {
            if (!_environment.IsDevelopment() || !IsTestUser(userEmail))
            {
                throw new AccountSiteException("There is no live login for this user.");
            }

            JsonElement account = await SendAsync(cancellationToken);
            if (!HasKey(account, thumbprint))
            {
                throw new AccountSiteException("The account site has a different private key for the test user than the local database.");
            }

            return account;
        }

        private bool IsTestUser(string userEmail)
        {
            return !string.IsNullOrWhiteSpace(_settings.Email)
                && string.Equals(_settings.Email.Trim(), userEmail.Trim(), StringComparison.OrdinalIgnoreCase);
        }

        private async Task<JsonElement> SendAsync(CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(_settings.Password))
            {
                throw new AccountSiteException("TestAccountSite:Password is missing.");
            }

            if (!Uri.TryCreate(_settings.BaseUrl.TrimEnd('/') + "/usersv2/my/account", UriKind.Absolute, out Uri? url) || (url.Scheme != Uri.UriSchemeHttps && !url.IsLoopback))
            {
                throw new AccountSiteException("TestAccountSite:BaseUrl must be an https address, for example https://site/api/.");
            }

            using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Credentials());

            try
            {
                using HttpResponseMessage response = await _httpClient.SendAsync(request, cancellationToken);
                if (!response.IsSuccessStatusCode)
                {
                    throw new AccountSiteException($"The account site refused the test user with status {(int)response.StatusCode}.");
                }

                return await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken);
            }
            catch (HttpRequestException ex)
            {
                throw new AccountSiteException("The account site can't be reached.", ex);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new AccountSiteException("The account site did not answer in time.", ex);
            }
            catch (JsonException ex)
            {
                throw new AccountSiteException("The account site did not return account data.", ex);
            }
        }

        private string Credentials()
        {
            string password = Convert.ToBase64String(Encoding.UTF8.GetBytes(_settings.Password));
            return Convert.ToBase64String(Encoding.ASCII.GetBytes($"{_settings.Email.Trim()}:{password}"));
        }

        private static bool HasKey(JsonElement account, string thumbprint)
        {
            return account.ValueKind == JsonValueKind.Object
                && account.TryGetProperty("keys", out JsonElement keys)
                && keys.ValueKind == JsonValueKind.Array
                && keys.EnumerateArray().Any(key => key.TryGetProperty("thumbprint", out JsonElement value)
                    && string.Equals(value.GetString(), thumbprint, StringComparison.OrdinalIgnoreCase));
        }
    }
}
