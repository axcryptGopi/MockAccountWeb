using axcrypt.yubikey.registration.Model;
using axcrypt.yubikey.registration.Repository.DataModel;
using axcrypt.yubikey.registration.Repository.Providers.Interface;
using axcrypt.yubikey.registration.Services.Interfaces;
using axcrypt.yubikey.registration.Utility;
using Fido2NetLib;
using Fido2NetLib.Cbor;
using Fido2NetLib.Objects;
using Microsoft.Extensions.Caching.Memory;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace axcrypt.yubikey.registration.Services.Implementations
{
    public class YubiKeyService : IYubiKeyService
    {
        private readonly IFido2 _fido2;
        private readonly IYubiKeyProvider _yubiKeyProvider;
        private readonly IApprovedSecurityKeys _approvedSecurityKeys;
        private readonly IAccountSiteClient _accountSiteClient;
        private readonly IMemoryCache _cache;
        private readonly ILogger<YubiKeyService> _logger;

        public YubiKeyService(IFido2 fido2, IYubiKeyProvider yubiKeyProvider, IApprovedSecurityKeys approvedSecurityKeys, IAccountSiteClient accountSiteClient, IMemoryCache cache, ILogger<YubiKeyService> logger)
        {
            _fido2 = fido2;
            _yubiKeyProvider = yubiKeyProvider;
            _approvedSecurityKeys = approvedSecurityKeys;
            _accountSiteClient = accountSiteClient;
            _cache = cache;
            _logger = logger;
        }

        private static string CacheKey(long userId) => $"YubiKey:Register:{userId}";

        private static string LoginCacheKey(long userId) => $"YubiKey:Login:{userId}";

        public Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            return _yubiKeyProvider.GetUserIdAsync(userEmail, cancellationToken);
        }

        public async Task<bool> CanAddKeyAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            if (await _yubiKeyProvider.HasActiveBusinessPlanAsync(userEmail, cancellationToken))
            {
                return true;
            }

            string? plan = await _yubiKeyProvider.GetActivePrivatePlanAsync(userEmail, cancellationToken);
            return plan is "Premium" or "Business";
        }

        public async Task<CredentialCreateOptions> GenerateRegistrationOptions(long userId, string userEmail)
        {
            List<byte[]> existingCredentials = await _yubiKeyProvider.GetCredentialIdsAsync(userId);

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
            _cache.Set(CacheKey(userId), options, TimeSpan.FromMinutes(5));

            return options;
        }

        public async Task<RegistrationResult> CompleteRegistration(long userId, RegisterCompleteRequest request, CancellationToken cancellationToken = default)
        {
            AuthenticatorAttestationRawResponse attestationResponse = request.Attestation;

            if (!_cache.TryGetValue(CacheKey(userId), out CredentialCreateOptions? originalOptions)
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
                        AttestationResponse = attestationResponse,
                        OriginalOptions = originalOptions,
                        IsCredentialIdUniqueToUserCallback = async (args, ct) =>
                            !await _yubiKeyProvider.CredentialIdExistsAsync(args.CredentialId, ct)
                    },
                    cancellationToken);
            }
            catch (Fido2VerificationException)
            {
                return RegistrationResult.Invalid;
            }

            if (!_approvedSecurityKeys.IsApproved(credential.AaGuid, attestationResponse.Response.AttestationObject))
            {
                return RegistrationResult.ModelNotApproved;
            }

            bool hmacSecretSigned = HmacSecretInAuthenticatorData(attestationResponse.Response.AttestationObject);
            bool prfReportedByClient = attestationResponse.ClientExtensionResults?.PRF?.Enabled == true;
            bool prfEnabled = hmacSecretSigned || prfReportedByClient;
            _logger.LogInformation("Security key PRF for user {UserId}: authenticator data {Signed}, client {Client}", userId, hmacSecretSigned, prfReportedByClient);

            bool hasEncryptedPrivateKey = !string.IsNullOrEmpty(request.AccountKey?.KeyPair?.PrivateEncryptedPem);
            if (hasEncryptedPrivateKey && !prfEnabled)
            {
                // Without PRF no salt is kept, so the private key could never be decrypted.
                _logger.LogWarning("Encrypted private key sent for a security key without PRF, user {UserId}", userId);
                return RegistrationResult.Invalid;
            }

            UserAccountsDAO? privateKeyRecord = null;
            if (hasEncryptedPrivateKey)
            {
                privateKeyRecord = await CreatePrivateKeyRecordAsync(request, credential.Id, cancellationToken);
                if (privateKeyRecord == null)
                {
                    _logger.LogWarning("User {UserId} has no key pair {Thumbprint} to save a security key private key for", userId, request.AccountKey!.Thumbprint);
                    return RegistrationResult.Invalid;
                }
            }

            bool saved = await _yubiKeyProvider.AddCredentialAsync(new UserYubiKeyCredentialDAO
            {
                UserId = userId,
                CredentialId = credential.Id,
                PublicKey = credential.PublicKey,
                SignCount = credential.SignCount,
                AaGuid = credential.AaGuid,
                DeviceName = request.DeviceName.Trim(),
                PrfEnabled = prfEnabled,
                PrfSalt = prfEnabled ? originalOptions.Extensions?.PRF?.Eval?.First : null,
                Transports = TransportNames(credential.Transports),
                Created = DateTime.UtcNow
            }, privateKeyRecord, cancellationToken);

            if (!saved)
            {
                return RegistrationResult.Invalid;
            }

            _cache.Remove(CacheKey(userId));

            return RegistrationResult.Saved;
        }

        private static string? TransportNames(AuthenticatorTransport[]? transports)
        {
            return transports is { Length: > 0 }
                ? string.Join(",", transports.Distinct().Select(transport => JsonSerializer.Serialize(transport).Trim('"')))
                : null;
        }

        // The same record the DB API saves for Account: a copy of the passphrase record, which proves the key pair
        // belongs to this user, with the private key encrypted with the security key's PRF output instead.
        private async Task<UserAccountsDAO?> CreatePrivateKeyRecordAsync(RegisterCompleteRequest request, byte[] credentialId, CancellationToken cancellationToken)
        {
            UserAccountsDAO? passphraseRecord = await _yubiKeyProvider.GetPassphraseRecordAsync(request.UserEmail, request.AccountKey!.Thumbprint!.Trim(), cancellationToken);
            if (passphraseRecord == null)
            {
                return null;
            }

            DateTime now = DateTime.UtcNow;
            return new UserAccountsDAO
            {
                User = passphraseRecord.User,
                UserId = passphraseRecord.UserId,
                SubscriptionLevel = passphraseRecord.SubscriptionLevel,
                AccountStatus = passphraseRecord.AccountStatus,
                Signature = passphraseRecord.Signature,
                Thumbprint = passphraseRecord.Thumbprint,
                KeypairStatus = passphraseRecord.KeypairStatus,
                PublicKey = passphraseRecord.PublicKey,
                PrivateKey = Convert.FromBase64String(request.AccountKey.KeyPair!.PrivateEncryptedPem!),
                CredentialId = System.Buffers.Text.Base64Url.EncodeToString(credentialId),
                Created = now,
                Updated = now
            };
        }

        // The key signs this, unlike clientExtensionResults which only the app reports.
        private static bool HmacSecretInAuthenticatorData(byte[] attestationObject)
        {
            CborMap attestation = (CborMap)CborObject.Decode(attestationObject);
            AuthenticatorData authenticatorData = AuthenticatorData.Parse((byte[])attestation["authData"]!);
            if (!authenticatorData.HasExtensionsData)
            {
                return false;
            }

            CborMap extensions = (CborMap)CborObject.Decode(authenticatorData.Extensions.GetBytes());
            foreach (KeyValuePair<CborObject, CborObject> entry in extensions)
            {
                if (entry.Key.Type == CborType.TextString && (string)entry.Key == "hmac-secret")
                {
                    return entry.Value.Type == CborType.Boolean && (bool)entry.Value;
                }
            }

            return false;
        }

        public async Task<string?> GenerateLoginOptionsAsync(long userId, string userEmail, CancellationToken cancellationToken = default)
        {
            List<UserYubiKeyCredentialDAO> credentials = await _yubiKeyProvider.GetActiveCredentialsAsync(userId, cancellationToken);
            List<string> privateKeyCredentialIds = await _yubiKeyProvider.GetPrivateKeyCredentialIdsAsync(userEmail, cancellationToken);

            List<PublicKeyCredentialDescriptor> allowedCredentials = new List<PublicKeyCredentialDescriptor>();
            JsonObject saltsByCredential = new JsonObject();
            foreach (UserYubiKeyCredentialDAO credential in credentials)
            {
                string credentialId = System.Buffers.Text.Base64Url.EncodeToString(credential.CredentialId);
                if (!credential.PrfEnabled || credential.PrfSalt == null || !privateKeyCredentialIds.Contains(credentialId))
                {
                    continue;
                }

                allowedCredentials.Add(new PublicKeyCredentialDescriptor(credential.CredentialId));
                saltsByCredential[credentialId] = new JsonObject { ["first"] = System.Buffers.Text.Base64Url.EncodeToString(credential.PrfSalt) };
            }

            if (allowedCredentials.Count == 0)
            {
                return null;
            }

            AssertionOptions options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
            {
                AllowedCredentials = allowedCredentials,
                UserVerification = UserVerificationRequirement.Required
            });

            _cache.Set(LoginCacheKey(userId), options, TimeSpan.FromMinutes(5));

            JsonObject json = JsonNode.Parse(options.ToJson())!.AsObject();
            json["extensions"] = new JsonObject { ["prf"] = new JsonObject { ["evalByCredential"] = saltsByCredential } };
            return json.ToJsonString();
        }

        public async Task<LoginCompleteResponse?> CompleteLoginAsync(long userId, LoginCompleteRequest request, CancellationToken cancellationToken = default)
        {
            if (!_cache.TryGetValue(LoginCacheKey(userId), out AssertionOptions? originalOptions)
                || originalOptions is null)
            {
                return null;
            }

            _cache.Remove(LoginCacheKey(userId));

            UserYubiKeyCredentialDAO? credential = await _yubiKeyProvider.GetActiveCredentialAsync(userId, request.Assertion.RawId, cancellationToken);
            if (credential == null)
            {
                return null;
            }

            VerifyAssertionResult result;
            try
            {
                result = await _fido2.MakeAssertionAsync(
                    new MakeAssertionParams
                    {
                        AssertionResponse = request.Assertion,
                        OriginalOptions = originalOptions,
                        StoredPublicKey = credential.PublicKey,
                        StoredSignatureCounter = (uint)credential.SignCount,
                        IsUserHandleOwnerOfCredentialIdCallback = (args, ct) =>
                            Task.FromResult(args.UserHandle.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(userId.ToString())))
                    },
                    cancellationToken);
            }
            catch (Fido2VerificationException ex)
            {
                _logger.LogWarning(ex, "Security key sign-in was not verified for user {UserId}", userId);
                return null;
            }

            string credentialId = System.Buffers.Text.Base64Url.EncodeToString(credential.CredentialId);
            UserAccountsDAO? privateKeyRecord = await _yubiKeyProvider.GetPrivateKeyRecordAsync(request.UserEmail, credentialId, cancellationToken);
            if (privateKeyRecord?.PrivateKey == null)
            {
                _logger.LogWarning("User {UserId} has no private key record for the security key", userId);
                return null;
            }

            JsonElement account = await _accountSiteClient.GetAccountAsync(request.UserEmail, privateKeyRecord.Thumbprint, cancellationToken);

            DateTime now = DateTime.UtcNow;
            credential.SignCount = result.SignCount;
            credential.LastUsedAt = now;
            credential.Updated = now;
            if (!await _yubiKeyProvider.UpdateCredentialAsync(credential, cancellationToken))
            {
                return null;
            }

            return new LoginCompleteResponse
            {
                CredentialId = credentialId,
                AccountKey = CreateAccountKeyResponse(privateKeyRecord, privateKeyRecord.PrivateKey),
                Account = account
            };
        }

        private static AccountKeyResponse CreateAccountKeyResponse(UserAccountsDAO record, byte[] privateKey)
        {
            return new AccountKeyResponse
            {
                User = record.User ?? string.Empty,
                Thumbprint = record.Thumbprint,
                KeyPair = new KeyPairResponse
                {
                    PublicPem = record.PublicKey,
                    PrivateEncryptedPem = Convert.ToBase64String(privateKey)
                },
                Timestamp = record.Created,
                Status = record.KeypairStatus
            };
        }

        public async Task<List<SecurityKeySignInResponse>> GetSignInKeysAsync(long userId, string userEmail, CancellationToken cancellationToken = default)
        {
            string rpId = _fido2.GetAssertionOptions(new GetAssertionOptionsParams()).RpId!;
            List<UserYubiKeyCredentialDAO> credentials = await _yubiKeyProvider.GetActiveCredentialsAsync(userId, cancellationToken);
            List<SecurityKeySignInResponse> keys = new List<SecurityKeySignInResponse>();
            foreach (UserYubiKeyCredentialDAO credential in credentials.Where(c => c.PrfEnabled && c.PrfSalt != null))
            {
                UserAccountsDAO? record = await _yubiKeyProvider.GetPrivateKeyRecordAsync(userEmail, System.Buffers.Text.Base64Url.EncodeToString(credential.CredentialId), cancellationToken);
                if (record?.PrivateKey == null)
                {
                    continue;
                }

                keys.Add(new SecurityKeySignInResponse
                {
                    RpId = rpId,
                    CredentialId = credential.CredentialId,
                    PrfSalt = credential.PrfSalt!,
                    AccountKey = CreateAccountKeyResponse(record, record.PrivateKey)
                });
            }

            return keys;
        }

        public async Task<List<SecurityKeyResponse>> GetKeysAsync(long userId, CancellationToken cancellationToken = default)
        {
            List<UserYubiKeyCredentialDAO> keys = await _yubiKeyProvider.GetActiveCredentialsAsync(userId, cancellationToken);

            return keys.Select(x => new SecurityKeyResponse
            {
                Id = x.Id,
                CredentialId = System.Buffers.Text.Base64Url.EncodeToString(x.CredentialId),
                Name = x.DeviceName ?? string.Empty,
                Model = _approvedSecurityKeys.GetModelName(x.AaGuid),
                AddedUtc = x.Created,
                LastUsedUtc = x.LastUsedAt,
                PrfEnabled = x.PrfEnabled
            }).ToList();
        }

        public async Task<bool> RenameKeyAsync(long userId, int keyId, string deviceName, CancellationToken cancellationToken = default)
        {
            UserYubiKeyCredentialDAO? key = await _yubiKeyProvider.GetActiveCredentialAsync(userId, keyId, cancellationToken);
            if (key == null)
            {
                return false;
            }

            key.DeviceName = deviceName.Trim();
            key.Updated = DateTime.UtcNow;
            return await _yubiKeyProvider.UpdateCredentialAsync(key, cancellationToken);
        }

        public async Task<bool> RemoveKeyAsync(long userId, int keyId, string userEmail, CancellationToken cancellationToken = default)
        {
            UserYubiKeyCredentialDAO? key = await _yubiKeyProvider.GetActiveCredentialAsync(userId, keyId, cancellationToken);
            if (key == null)
            {
                return false;
            }

            return await _yubiKeyProvider.DeleteCredentialAsync(key, userEmail, cancellationToken);
        }
    }
}
