using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    [Table("FIDOAuthenticator")]
    public class FIDOAuthenticator : BaseTimestampDAO
    {
        [Key]
        [Column("id")]
        public int Id { get; set; }

        [Column("userid")]
        public long UserId { get; set; }

        [Column("typeid")]
        public FIDOAuthenticatorTypeId TypeId { get; set; }

        [Required]
        [Column("credentialid")]
        public byte[] CredentialId { get; set; } = Array.Empty<byte>();

        [Required]
        [Column("publickey")]
        public byte[] PublicKey { get; set; } = Array.Empty<byte>();

        [Column("signcount")]
        public long SignCount { get; set; }

        // The salt only, never the PRF output. Null: the key has no PRF.
        [Column("prfsalt")]
        public byte[]? PrfSalt { get; set; }

        // The account's private key, encrypted with this key's PRF output. Never store it unencrypted.
        [Column("privatekey")]
        public byte[]? PrivateKey { get; set; }

        [Column("aaguid")]
        public Guid AaGuid { get; set; }

        [Required]
        [MaxLength(100)]
        [Column("devicename")]
        public string DeviceName { get; set; } = string.Empty;

        [MaxLength(50)]
        [Column("transports")]
        public string? Transports { get; set; }

        [Column("lastused_utc")]
        public DateTime? LastUsedAt { get; set; }

        [NotMapped]
        public bool PrfEnabled => PrfSalt != null;
    }
}
