using AxCrypt.Authenticator.Fido2.Contracts;
using AxCrypt.Authenticator.Fido2.Contracts.Enums;
using AxCrypt.Authenticator.Fido2.Exceptions;
using AxCrypt.Authenticator.Fido2.Models;
using AxCrypt.Authenticator.Fido2.Models.Enums;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace AxCrypt.Authenticator.Fido2
{
    public class Fido2AuthService
    {
        private readonly IFido2 _fido2;
        private readonly IAccountWeb _accountWeb;
        private readonly Fido2AuthRepo _repo;
        private readonly ApprovedAuthenticators _approvedAuthenticators;
        private readonly IMemoryCache _cache;
        private readonly ILogger<Fido2AuthService> _logger;

        public Fido2AuthService(IFido2 fido2, IAccountWeb accountWeb, Fido2AuthRepo repo, ApprovedAuthenticators approvedAuthenticators, IMemoryCache cache, ILogger<Fido2AuthService> logger)
        {
            _fido2 = fido2;
            _accountWeb = accountWeb;
            _repo = repo;
            _approvedAuthenticators = approvedAuthenticators;
            _cache = cache;
            _logger = logger;
        }

        // Step 1 of registration. The returned options are what the authenticator needs to create a credential.
        // Throws UserNotFoundException when there is no user with this email.
        // Throws PlanRequiredException when the user's plan does not allow adding a key.
        public async Task<CredentialCreateOptions> BeginRegistrationAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            long userId = await GetRegistrationUserIdAsync(userEmail, cancellationToken);

            List<byte[]> existingCredentials = await _repo.GetCredentialIdsAsync(userId, cancellationToken);

            List<PublicKeyCredentialDescriptor> excludeCredentials = existingCredentials
                .Select(id => new PublicKeyCredentialDescriptor(id))
                .ToList();

            Fido2User user = new Fido2User
            {
                Id = Encoding.UTF8.GetBytes(userId.ToString()),
                Name = userEmail,
                DisplayName = userEmail
            };

            CredentialCreateOptions options = _fido2.RequestNewCredential(new RequestNewCredentialParams
            {
                User = user,
                ExcludeCredentials = excludeCredentials,
                AuthenticatorSelection = new AuthenticatorSelection
                {
                    ResidentKey = ResidentKeyRequirement.Preferred,
                    UserVerification = UserVerificationRequirement.Required
                },
                AttestationPreference = AttestationConveyancePreference.Direct,
                Extensions = new AuthenticationExtensionsClientInputs
                {
                    PRF = new AuthenticationExtensionsPRFInputs
                    {
                        Eval = new AuthenticationExtensionsPRFValues { First = RandomNumberGenerator.GetBytes(32) }
                    }
                }
            });

            // Options are single-use and expire after 5 minutes.
            _cache.Set(Fido2AuthHelper.RegistrationCacheKey(userId), options, TimeSpan.FromMinutes(5));

            return options;
        }

        // Step 2 of registration. Checks the authenticator's answer to the options from step 1 and saves the credential.
        // Throws UserNotFoundException when there is no user with this email.
        // Throws PlanRequiredException when the user's plan does not allow adding a key.
        // encryptedAccountPrivateKey must be encrypted with the authenticator's PRF output. Null when the app sends none.
        public async Task<RegistrationResult> CompleteRegistrationAsync(string userEmail, string deviceName, AuthenticatorAttestationRawResponse attestation, byte[]? encryptedAccountPrivateKey, CancellationToken cancellationToken = default)
        {
            long userId = await GetRegistrationUserIdAsync(userEmail, cancellationToken);

            if (!_cache.TryGetValue(Fido2AuthHelper.RegistrationCacheKey(userId), out CredentialCreateOptions? originalOptions)
                || originalOptions is null)
            {
                return RegistrationResult.Invalid;
            }

            RegisteredPublicKeyCredential credential;
            try
            {
                credential = await _fido2.MakeNewCredentialAsync(
                    new MakeNewCredentialParams
                    {
                        AttestationResponse = attestation,
                        OriginalOptions = originalOptions,
                        IsCredentialIdUniqueToUserCallback = async (args, ct) =>
                            !await _repo.CredentialIdExistsAsync(args.CredentialId, ct)
                    },
                    cancellationToken);
            }
            catch (Fido2VerificationException ex)
            {
                _logger.LogWarning(ex, "Registration was not verified for user {UserId}", userId);
                return RegistrationResult.Invalid;
            }

            if (!_approvedAuthenticators.IsApproved(credential.AaGuid, attestation.Response.AttestationObject))
            {
                return RegistrationResult.ModelNotApproved;
            }

            bool prfEnabled = Fido2AuthHelper.SupportsPrf(attestation.Response.AttestationObject)
                || attestation.ClientExtensionResults?.PRF?.Enabled == true;

            bool hasAccountPrivateKey = encryptedAccountPrivateKey is { Length: > 0 };
            if (hasAccountPrivateKey && !prfEnabled)
            {
                // Without PRF no salt is kept, so the private key could never be decrypted.
                _logger.LogWarning("Encrypted private key sent for an authenticator without PRF, user {UserId}", userId);
                return RegistrationResult.Invalid;
            }

            bool saved = await _repo.AddAsync(new FIDOAuthenticator
            {
                UserId = userId,
                TypeId = FIDOAuthenticatorTypeId.YubiKey, // The approved list has only YubiKeys.
                CredentialId = credential.Id,
                CredentialPublicKey = credential.PublicKey,
                SignCount = credential.SignCount,
                PrfSalt = prfEnabled ? originalOptions.Extensions?.PRF?.Eval?.First : null,
                AccountPrivateKey = hasAccountPrivateKey ? encryptedAccountPrivateKey : null,
                AaGuid = credential.AaGuid,
                DeviceName = deviceName.Trim(),
                Transports = Fido2AuthHelper.TransportNames(credential.Transports),
                Created = DateTime.UtcNow
            }, cancellationToken);

            if (!saved)
            {
                return RegistrationResult.Invalid;
            }

            _cache.Remove(Fido2AuthHelper.RegistrationCacheKey(userId));

            return RegistrationResult.Saved;
        }

        // Throws UserNotFoundException when there is no user with this email.
        public async Task<List<SecurityKeyResponse>> GetKeysAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            long userId = await GetExistingUserIdAsync(userEmail, cancellationToken);

            List<FIDOAuthenticator> keys = await _repo.GetActiveAsync(userId, cancellationToken);

            return keys.Select(x => new SecurityKeyResponse
            {
                Id = x.Id,
                CredentialId = System.Buffers.Text.Base64Url.EncodeToString(x.CredentialId),
                Name = x.DeviceName,
                Model = _approvedAuthenticators.GetModelName(x.AaGuid),
                AddedUtc = x.Created,
                LastUsedUtc = x.LastUsedAt,
                PrfEnabled = x.PrfEnabled
            }).ToList();
        }

        // Step 1 of sign-in. Returns the options as JSON, because Fido2NetLib can't send a separate PRF salt for each credential.
        // Returns null when the user has no authenticator that can unlock the account.
        // Throws UserNotFoundException when there is no user with this email.
        public async Task<string?> BeginLoginAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            long userId = await GetExistingUserIdAsync(userEmail, cancellationToken);

            List<FIDOAuthenticator> authenticators = await GetLoginAuthenticatorsAsync(userId, cancellationToken);
            if (authenticators.Count == 0)
            {
                return null;
            }

            JsonObject saltsByCredential = new JsonObject();
            foreach (FIDOAuthenticator authenticator in authenticators)
            {
                saltsByCredential[System.Buffers.Text.Base64Url.EncodeToString(authenticator.CredentialId)] =
                    new JsonObject { ["first"] = System.Buffers.Text.Base64Url.EncodeToString(authenticator.PrfSalt!) };
            }

            AssertionOptions options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
            {
                AllowedCredentials = authenticators.Select(x => new PublicKeyCredentialDescriptor(x.CredentialId)).ToList(),
                UserVerification = UserVerificationRequirement.Required
            });

            // Options are single-use and expire after 5 minutes.
            _cache.Set(Fido2AuthHelper.LoginCacheKey(userId), options, TimeSpan.FromMinutes(5));

            JsonObject json = JsonNode.Parse(options.ToJson())!.AsObject();
            json["extensions"] = new JsonObject { ["prf"] = new JsonObject { ["evalByCredential"] = saltsByCredential } };
            return json.ToJsonString();
        }

        // Step 2 of sign-in. Checks the authenticator's answer to the options from step 1 and returns the account data.
        // Returns null when the sign-in has expired or can't be verified.
        // Throws UserNotFoundException when there is no user with this email.
        public async Task<LoginCompleteResponse?> CompleteLoginAsync(string userEmail, AuthenticatorAssertionRawResponse assertion, CancellationToken cancellationToken = default)
        {
            long userId = await GetExistingUserIdAsync(userEmail, cancellationToken);

            if (!_cache.TryGetValue(Fido2AuthHelper.LoginCacheKey(userId), out AssertionOptions? originalOptions)
                || originalOptions is null)
            {
                return null;
            }

            _cache.Remove(Fido2AuthHelper.LoginCacheKey(userId));

            FIDOAuthenticator? authenticator = await _repo.FindActiveAsync(userId, assertion.RawId, cancellationToken);
            if (authenticator == null)
            {
                return null;
            }

            VerifyAssertionResult result;
            try
            {
                result = await _fido2.MakeAssertionAsync(
                    new MakeAssertionParams
                    {
                        AssertionResponse = assertion,
                        OriginalOptions = originalOptions,
                        StoredPublicKey = authenticator.CredentialPublicKey,
                        StoredSignatureCounter = (uint)authenticator.SignCount,
                        IsUserHandleOwnerOfCredentialIdCallback = (args, ct) =>
                            Task.FromResult(args.UserHandle.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(userId.ToString())))
                    },
                    cancellationToken);
            }
            catch (Fido2VerificationException ex)
            {
                _logger.LogWarning(ex, "Sign-in was not verified for user {UserId}", userId);
                return null;
            }

            if (authenticator.AccountPrivateKey == null)
            {
                _logger.LogWarning("The authenticator of user {UserId} has no account private key", userId);
                return null;
            }

            UserAccount account = await _accountWeb.GetAccountAsync(userId, cancellationToken);
            account.UserName = userEmail.Trim();
            account.AccountKeys = new List<AccountKey> { CreateAccountKey(authenticator, account.UserName) };

            DateTime now = DateTime.UtcNow;
            authenticator.SignCount = result.SignCount;
            authenticator.LastUsedAt = now;
            authenticator.Updated = now;
            if (!await _repo.SaveAsync(cancellationToken))
            {
                return null;
            }

            return new LoginCompleteResponse
            {
                CredentialId = System.Buffers.Text.Base64Url.EncodeToString(authenticator.CredentialId),
                AccountKey = CreateAccountKeyResponse(authenticator, userEmail),
                Account = account
            };
        }

        // The keys the user can sign in with. Throws UserNotFoundException when there is no user with this email.
        public async Task<List<SecurityKeySignInResponse>> GetLoginKeysAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            long userId = await GetExistingUserIdAsync(userEmail, cancellationToken);
            string rpId = _fido2.GetAssertionOptions(new GetAssertionOptionsParams()).RpId!;

            List<FIDOAuthenticator> authenticators = await GetLoginAuthenticatorsAsync(userId, cancellationToken);

            return authenticators.Select(x => new SecurityKeySignInResponse
            {
                RpId = rpId,
                CredentialId = x.CredentialId,
                PrfSalt = x.PrfSalt!,
                AccountKey = CreateAccountKeyResponse(x, userEmail)
            }).ToList();
        }

        // Signing in needs both the PRF salt and the encrypted private key to unlock the account.
        private async Task<List<FIDOAuthenticator>> GetLoginAuthenticatorsAsync(long userId, CancellationToken cancellationToken)
        {
            List<FIDOAuthenticator> authenticators = await _repo.GetActiveAsync(userId, cancellationToken);
            return authenticators.Where(x => x.PrfSalt != null && x.AccountPrivateKey != null).ToList();
        }

        // The same key as CreateAccountKeyResponse, in the format UserAccount uses.
        private static AccountKey CreateAccountKey(FIDOAuthenticator authenticator, string userEmail)
        {
            return new AccountKey
            {
                User = userEmail,
                KeyPair = new KeyPair
                {
                    // TODO: this is the authenticator's public key. The account's public key and thumbprint are not stored yet.
                    PublicPem = Convert.ToBase64String(authenticator.CredentialPublicKey),
                    PrivateEncryptedPem = Convert.ToBase64String(authenticator.AccountPrivateKey!)
                },
                Timestamp = authenticator.Created,
                Status = PrivateKeyStatus.PassphraseKnown,
                UserKeyPairStatus = PrivateKeyStatus.PassphraseKnown
            };
        }

        private static AccountKeyResponse CreateAccountKeyResponse(FIDOAuthenticator authenticator, string userEmail)
        {
            return new AccountKeyResponse
            {
                User = userEmail,
                Thumbprint = "",
                KeyPair = new KeyPairResponse
                {
                    PublicPem = Convert.ToBase64String(authenticator.CredentialPublicKey),
                    PrivateEncryptedPem = Convert.ToBase64String(authenticator.AccountPrivateKey!)
                },
                Timestamp = authenticator.Created,
                Status = 1,
            };
        }

        // Returns false when the user has no such key. Throws UserNotFoundException when there is no user with this email.
        public async Task<bool> RenameKeyAsync(string userEmail, int keyId, string deviceName, CancellationToken cancellationToken = default)
        {
            long userId = await GetExistingUserIdAsync(userEmail, cancellationToken);

            FIDOAuthenticator? authenticator = await _repo.FindActiveAsync(userId, keyId, cancellationToken);
            if (authenticator == null)
            {
                return false;
            }

            authenticator.DeviceName = deviceName.Trim();
            authenticator.Updated = DateTime.UtcNow;
            return await _repo.SaveAsync(cancellationToken);
        }

        // Marks the key as deleted; the row stays in the table.
        // Returns false when the user has no such key. Throws UserNotFoundException when there is no user with this email.
        public async Task<bool> RemoveKeyAsync(string userEmail, int keyId, CancellationToken cancellationToken = default)
        {
            long userId = await GetExistingUserIdAsync(userEmail, cancellationToken);

            FIDOAuthenticator? authenticator = await _repo.FindActiveAsync(userId, keyId, cancellationToken);
            if (authenticator == null)
            {
                return false;
            }

            DateTime now = DateTime.UtcNow;
            authenticator.Deleted = now;
            authenticator.Updated = now;
            return await _repo.SaveAsync(cancellationToken);
        }

        private async Task<long> GetRegistrationUserIdAsync(string userEmail, CancellationToken cancellationToken)
        {
            long userId = await GetExistingUserIdAsync(userEmail, cancellationToken);
            return await _accountWeb.CanAddKeyAsync(userId, cancellationToken) ? userId : throw new PlanRequiredException();
        }

        private async Task<long> GetExistingUserIdAsync(string userEmail, CancellationToken cancellationToken)
        {
            long userId = await _accountWeb.GetUserIdAsync(userEmail, cancellationToken);
            return userId > 0 ? userId : throw new UserNotFoundException();
        }
    }
}
