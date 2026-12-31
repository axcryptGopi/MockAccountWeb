using AxCrypt.Authenticator.Fido2.Settings;
using Fido2NetLib.Cbor;
using Microsoft.Extensions.Logging;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace AxCrypt.Authenticator.Fido2
{
    // The authenticator models users may register. The list is built into the library from approved-security-keys.json.
    public sealed class ApprovedAuthenticators
    {
        private const string SettingsFileName = "approved-security-keys.json";

        private const string DefaultModelName = "Security key";

        private const string AaGuidExtensionOid = "1.3.6.1.4.1.45724.1.1.4";

        private readonly ApprovedAuthenticatorSettings _settings;
        private readonly ILogger<ApprovedAuthenticators> _logger;

        public ApprovedAuthenticators(ILogger<ApprovedAuthenticators> logger)
            : this(LoadSettings(), logger)
        {
        }

        // For tests, which can't use real certificates.
        public ApprovedAuthenticators(ApprovedAuthenticatorSettings settings, ILogger<ApprovedAuthenticators> logger)
        {
            _settings = settings;
            _logger = logger;
        }

        public string RejectedMessage => _settings.RejectedMessage;

        public string GetModelName(Guid aaGuid)
        {
            return _settings.Brands
                .SelectMany(brand => brand.Models)
                .FirstOrDefault(model => model.Ids.Contains(aaGuid))?.Name ?? DefaultModelName;
        }

        // True when the model is on the approved list and its attestation proves it really is that model.
        public bool IsApproved(Guid aaGuid, byte[] attestationObject)
        {
            SecurityKeyBrand? brand = aaGuid == Guid.Empty
                ? null
                : _settings.Brands.FirstOrDefault(b => b.Models.Any(model => model.Ids.Contains(aaGuid)));
            if (brand == null)
            {
                _logger.LogWarning("Security key model {AaGuid} is not on the approved list", aaGuid);
                return false;
            }

            try
            {
                return IsSignedByBrand(brand, aaGuid, attestationObject);
            }
            catch (Exception ex) when (ex is CryptographicException or AsnContentException or FormatException or InvalidCastException)
            {
                _logger.LogWarning(ex, "The attestation of security key model {AaGuid} could not be read", aaGuid);
                return false;
            }
        }

        private static ApprovedAuthenticatorSettings LoadSettings()
        {
            using Stream stream = typeof(ApprovedAuthenticators).Assembly.GetManifestResourceStream(SettingsFileName)
                ?? throw new InvalidOperationException($"{SettingsFileName} is missing from the library.");
            using JsonDocument document = JsonDocument.Parse(stream);

            return document.RootElement.GetProperty("ApprovedSecurityKeys").Deserialize<ApprovedAuthenticatorSettings>()
                ?? throw new InvalidOperationException($"{SettingsFileName} is empty.");
        }

        private bool IsSignedByBrand(SecurityKeyBrand brand, Guid aaGuid, byte[] attestationObject)
        {
            CborMap attestation = (CborMap)CborObject.Decode(attestationObject);
            if (attestation["attStmt"] is not CborMap statement || statement["x5c"] is not CborArray { Length: > 0 } chainItems)
            {
                _logger.LogWarning("Security key model {AaGuid} sent no attestation certificate", aaGuid);
                return false;
            }

            List<X509Certificate2> certificates = new List<X509Certificate2>();
            try
            {
                foreach (CborObject item in chainItems.Values)
                {
                    certificates.Add(X509CertificateLoader.LoadCertificate((byte[])item));
                }

                X509Certificate2 keyCertificate = certificates[0];
                if (CertificateAaGuid(keyCertificate) != aaGuid)
                {
                    _logger.LogWarning("The attestation certificate is not for security key model {AaGuid}", aaGuid);
                    return false;
                }

                using X509Chain chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.DisableCertificateDownloads = true;
                AddCertificates(certificates, chain.ChainPolicy.CustomTrustStore, brand.RootCertificates);
                AddCertificates(certificates, chain.ChainPolicy.ExtraStore, brand.IntermediateCertificates);
                foreach (X509Certificate2 certificate in certificates.Skip(1).Take(chainItems.Length - 1))
                {
                    chain.ChainPolicy.ExtraStore.Add(certificate);
                }

                bool trusted = chain.Build(keyCertificate);
                if (!trusted)
                {
                    string status = string.Join(", ", chain.ChainStatus.Select(s => s.Status));
                    _logger.LogWarning("The attestation certificate of security key model {AaGuid} is not trusted for {Brand}: {Status}", aaGuid, brand.Name, status);
                }

                return trusted;
            }
            finally
            {
                foreach (X509Certificate2 certificate in certificates)
                {
                    certificate.Dispose();
                }
            }
        }

        private static void AddCertificates(List<X509Certificate2> certificates, X509Certificate2Collection store, List<string> encodedCertificates)
        {
            foreach (string encoded in encodedCertificates)
            {
                X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(encoded));
                certificates.Add(certificate);
                store.Add(certificate);
            }
        }

        private static Guid? CertificateAaGuid(X509Certificate2 certificate)
        {
            X509Extension? extension = certificate.Extensions[AaGuidExtensionOid];
            if (extension == null)
            {
                return null;
            }

            byte[] value = AsnDecoder.ReadOctetString(extension.RawData, AsnEncodingRules.DER, out _);
            return value.Length == 16 ? new Guid(value, bigEndian: true) : null;
        }
    }
}
