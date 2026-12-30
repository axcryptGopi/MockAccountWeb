using axcrypt.yubikey.registration.Authentication;
using axcrypt.yubikey.registration.Model;
using axcrypt.yubikey.registration.Services.Implementations;
using axcrypt.yubikey.registration.Services.Interfaces;
using Fido2NetLib;
using Microsoft.AspNetCore.Mvc;

namespace axcrypt.yubikey.registration.Controllers
{
    [AuthorizeAPI]
    [ApiController]
    [Route("api/[controller]")]
    public class YubiKeyController : ControllerBase
    {
        private const string UserNotFoundMessage = "User not found.";
        private const string KeyNotFoundMessage = "Security key not found.";
        private const string PlanRequiredMessage = "A Premium or Business plan is required to add a security key.";

        private readonly IYubiKeyService _yubiKeyService;
        private readonly IApprovedSecurityKeys _approvedSecurityKeys;
        private readonly ILogger<YubiKeyController> _logger;

        public YubiKeyController(IYubiKeyService yubiKeyService, IApprovedSecurityKeys approvedSecurityKeys, ILogger<YubiKeyController> logger)
        {
            _yubiKeyService = yubiKeyService;
            _approvedSecurityKeys = approvedSecurityKeys;
            _logger = logger;
        }

        [HttpPost("register/options")]
        public async Task<IActionResult> RegisterOptions([FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            if (userId <= 0)
            {
                return NotFound(UserNotFoundMessage);
            }

            if (!await _yubiKeyService.CanAddKeyAsync(request.UserEmail, cancellationToken))
            {
                return StatusCode(StatusCodes.Status402PaymentRequired, PlanRequiredMessage);
            }

            CredentialCreateOptions result = await _yubiKeyService.GenerateRegistrationOptions(userId, request.UserEmail);
            return Content(result.ToJson(), "application/json");
        }

        [HttpPost("register/complete")]
        public async Task<IActionResult> RegisterComplete([FromBody] RegisterCompleteRequest request, CancellationToken cancellationToken)
        {
            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            if (userId <= 0)
            {
                return NotFound(UserNotFoundMessage);
            }

            if (!await _yubiKeyService.CanAddKeyAsync(request.UserEmail, cancellationToken))
            {
                return StatusCode(StatusCodes.Status402PaymentRequired, PlanRequiredMessage);
            }

            RegistrationResult result = await _yubiKeyService.CompleteRegistration(userId, request, cancellationToken);
            if (result == RegistrationResult.ModelNotApproved)
            {
                return UnprocessableEntity(_approvedSecurityKeys.RejectedMessage);
            }

            if (result != RegistrationResult.Saved)
            {
                _logger.LogWarning("Security key registration failed for user {UserId}", userId);
                return BadRequest("Registration expired or invalid. Please try again.");
            }

            return Ok();
        }

        [HttpPost("login/options")]
        public async Task<IActionResult> LoginOptions([FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            string? options = userId <= 0 ? null : await _yubiKeyService.GenerateLoginOptionsAsync(userId, request.UserEmail, cancellationToken);
            if (options == null)
            {
                return NotFound(KeyNotFoundMessage);
            }

            return Content(options, "application/json");
        }

        [HttpPost("login/complete")]
        public async Task<IActionResult> LoginComplete([FromBody] LoginCompleteRequest request, CancellationToken cancellationToken)
        {
            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            LoginCompleteResponse? response;
            try
            {
                response = userId <= 0 ? null : await _yubiKeyService.CompleteLoginAsync(userId, request, cancellationToken);
            }
            catch (AccountSiteException ex)
            {
                _logger.LogError(ex, "Account data was not loaded for user {UserId}: {Reason}", userId, ex.Message);
                return StatusCode(StatusCodes.Status502BadGateway, ex.Message);
            }

            if (response == null)
            {
                _logger.LogWarning("Security key sign-in failed for user {UserId}", userId);
                return BadRequest("Sign-in expired or invalid. Please try again.");
            }

            return Ok(response);
        }

        [HttpPost("login/keys")]
        public async Task<IActionResult> LoginKeys([FromBody] UserRequest request, [FromServices] IHostEnvironment environment, CancellationToken cancellationToken)
        {
            if (!environment.IsDevelopment())
            {
                return NotFound();
            }

            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            if (userId <= 0)
            {
                return NotFound(UserNotFoundMessage);
            }

            return Ok(await _yubiKeyService.GetSignInKeysAsync(userId, request.UserEmail, cancellationToken));
        }

        [HttpPost("list")]
        public async Task<IActionResult> List([FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            if (userId <= 0)
            {
                return NotFound(UserNotFoundMessage);
            }

            List<SecurityKeyResponse> keys = await _yubiKeyService.GetKeysAsync(userId, cancellationToken);
            return Ok(keys);
        }

        [HttpPut("{id:int}")]
        public async Task<IActionResult> Rename(int id, [FromBody] RenameKeyRequest request, CancellationToken cancellationToken)
        {
            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            if (userId <= 0)
            {
                return NotFound(UserNotFoundMessage);
            }

            bool renamed = await _yubiKeyService.RenameKeyAsync(userId, id, request.DeviceName, cancellationToken);
            return renamed ? NoContent() : NotFound(KeyNotFoundMessage);
        }

        [HttpPost("{id:int}/remove")]
        public async Task<IActionResult> Remove(int id, [FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            long userId = await _yubiKeyService.GetUserIdAsync(request.UserEmail, cancellationToken);
            if (userId <= 0)
            {
                return NotFound(UserNotFoundMessage);
            }

            bool removed = await _yubiKeyService.RemoveKeyAsync(userId, id, request.UserEmail, cancellationToken);
            return removed ? NoContent() : NotFound(KeyNotFoundMessage);
        }
    }
}
