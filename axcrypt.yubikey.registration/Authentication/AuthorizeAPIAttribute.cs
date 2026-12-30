using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using System.Security.Cryptography;
using System.Text;

namespace axcrypt.yubikey.registration.Authentication
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class AuthorizeAPIAttribute : Attribute, IAsyncActionFilter
    {
        private const string ApiKeyHeader = "APIKey";

        public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
        {
            if (!context.HttpContext.Request.Headers.TryGetValue(ApiKeyHeader, out var providedKey)
                || string.IsNullOrWhiteSpace(providedKey))
            {
                context.Result = Unauthorized();
                return;
            }

            IConfiguration configuration = context.HttpContext.RequestServices
                .GetRequiredService<IConfiguration>();

            string expectedKey = configuration["Auth:ApiKey"] ?? string.Empty;

            if (string.IsNullOrEmpty(expectedKey) || !FixedTimeEquals(providedKey!, expectedKey))
            {
                context.Result = Unauthorized();
                return;
            }

            await next();
        }

        private static IActionResult Unauthorized() => new ContentResult
        {
            StatusCode = StatusCodes.Status401Unauthorized,
            Content = "Not authorized",
        };

        private static bool FixedTimeEquals(string a, string b)
        {
            byte[] x = Encoding.UTF8.GetBytes(a);
            byte[] y = Encoding.UTF8.GetBytes(b);
            return CryptographicOperations.FixedTimeEquals(x, y);
        }
    }
}