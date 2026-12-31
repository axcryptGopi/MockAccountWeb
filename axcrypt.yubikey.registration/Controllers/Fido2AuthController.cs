using AxCrypt.Authenticator.Fido2;
using AxCrypt.Authenticator.Fido2.Contracts;
using AxCrypt.Authenticator.Fido2.Contracts.Enums;
using AxCrypt.Authenticator.Fido2.Exceptions;
using axcrypt.yubikey.registration.Authentication;
using axcrypt.yubikey.registration.Model;
using Fido2NetLib;
using Microsoft.AspNetCore.Mvc;

namespace axcrypt.yubikey.registration.Controllers
{
    [AuthorizeAPI]
    [ApiController]
    // Fixed, because the desktop app calls this address.
    [Route("api/yubikey")]
    public class Fido2AuthController : ControllerBase
    {
        private const string UserNotFoundMessage = "User not found.";
        private const string KeyNotFoundMessage = "Security key not found.";
        private const string PlanRequiredMessage = "A Premium or Business plan is required to add a security key.";

        private readonly Fido2AuthService _fido2AuthService;
        private readonly ApprovedAuthenticators _approvedAuthenticators;
        private readonly ILogger<Fido2AuthController> _logger;

        public Fido2AuthController(Fido2AuthService fido2AuthService, ApprovedAuthenticators approvedAuthenticators, ILogger<Fido2AuthController> logger)
        {
            _fido2AuthService = fido2AuthService;
            _approvedAuthenticators = approvedAuthenticators;
            _logger = logger;
        }

        [HttpPost("register/options")]
        public async Task<IActionResult> RegisterOptions([FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            try
            {
                CredentialCreateOptions options = await _fido2AuthService.BeginRegistrationAsync(request.UserEmail, cancellationToken);
                return Content(options.ToJson(), "application/json");
            }
            catch (UserNotFoundException)
            {
                return NotFound(UserNotFoundMessage);
            }
            catch (PlanRequiredException)
            {
                return StatusCode(StatusCodes.Status402PaymentRequired, PlanRequiredMessage);
            }
        }

        [HttpPost("register/complete")]
        public async Task<IActionResult> RegisterComplete([FromBody] RegisterCompleteRequest request, CancellationToken cancellationToken)
        {
            string? privateKey = request.AccountKey?.KeyPair?.PrivateEncryptedPem;
            byte[]? encryptedPrivateKey = string.IsNullOrEmpty(privateKey) ? null : Convert.FromBase64String(privateKey);

            RegistrationResult result;
            try
            {
                result = await _fido2AuthService.CompleteRegistrationAsync(request.UserEmail, request.DeviceName, request.Attestation, encryptedPrivateKey, cancellationToken);
            }
            catch (UserNotFoundException)
            {
                return NotFound(UserNotFoundMessage);
            }
            catch (PlanRequiredException)
            {
                return StatusCode(StatusCodes.Status402PaymentRequired, PlanRequiredMessage);
            }

            if (result == RegistrationResult.ModelNotApproved)
            {
                return UnprocessableEntity(_approvedAuthenticators.RejectedMessage);
            }

            if (result != RegistrationResult.Saved)
            {
                _logger.LogWarning("Security key registration failed");
                return BadRequest("Registration expired or invalid. Please try again.");
            }

            return Ok();
        }

        [HttpPost("login/options")]
        public async Task<IActionResult> LoginOptions([FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            try
            {
                string? options = await _fido2AuthService.BeginLoginAsync(request.UserEmail, cancellationToken);
                return options == null ? NotFound(KeyNotFoundMessage) : Content(options, "application/json");
            }
            catch (UserNotFoundException)
            {
                return NotFound(KeyNotFoundMessage);
            }
        }

        [HttpPost("login/complete")]
        public async Task<IActionResult> LoginComplete([FromBody] LoginCompleteRequest request, CancellationToken cancellationToken)
        {
            LoginCompleteResponse? response;
            try
            {
                response = await _fido2AuthService.CompleteLoginAsync(request.UserEmail, request.Assertion, cancellationToken);
            }
            catch (UserNotFoundException)
            {
                response = null;
            }

            if (response == null)
            {
                _logger.LogWarning("Security key sign-in failed");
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

            try
            {
                return Ok(await _fido2AuthService.GetLoginKeysAsync(request.UserEmail, cancellationToken));
            }
            catch (UserNotFoundException)
            {
                return NotFound(UserNotFoundMessage);
            }
        }

        [HttpPost("list")]
        public async Task<IActionResult> List([FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            try
            {
                List<SecurityKeyResponse> keys = await _fido2AuthService.GetKeysAsync(request.UserEmail, cancellationToken);
                return Ok(keys);
            }
            catch (UserNotFoundException)
            {
                return NotFound(UserNotFoundMessage);
            }
        }

        [HttpPut("{id:int}")]
        public async Task<IActionResult> Rename(int id, [FromBody] RenameKeyRequest request, CancellationToken cancellationToken)
        {
            try
            {
                bool renamed = await _fido2AuthService.RenameKeyAsync(request.UserEmail, id, request.DeviceName, cancellationToken);
                return renamed ? NoContent() : NotFound(KeyNotFoundMessage);
            }
            catch (UserNotFoundException)
            {
                return NotFound(UserNotFoundMessage);
            }
        }

        [HttpPost("{id:int}/remove")]
        public async Task<IActionResult> Remove(int id, [FromBody] UserRequest request, CancellationToken cancellationToken)
        {
            try
            {
                bool removed = await _fido2AuthService.RemoveKeyAsync(request.UserEmail, id, cancellationToken);
                return removed ? NoContent() : NotFound(KeyNotFoundMessage);
            }
            catch (UserNotFoundException)
            {
                return NotFound(UserNotFoundMessage);
            }
        }
    }
}
