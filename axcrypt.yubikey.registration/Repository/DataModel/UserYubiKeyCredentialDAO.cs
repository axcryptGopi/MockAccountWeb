using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    [Table("UserYubiKeyCredential")]
    [Index(nameof(CredentialId), IsUnique = true)]
    [Index(nameof(UserId))]
    public class UserYubiKeyCredentialDAO : BaseTimestampDAO
    {
        [Key]
        [Column("id")]
        public int Id { get; set; }

        [Required]
        [Column("userid")]
        public long UserId { get; set; }

        [Required]
        [Column("credentialid")]
        public byte[] CredentialId { get; set; } = Array.Empty<byte>();

        [Required]
        [Column("publickey")]
        public byte[] PublicKey { get; set; } = Array.Empty<byte>();

        [Column("signcount")]
        public long SignCount { get; set; }

        [MaxLength(100)]
        [Column("devicename")]
        public string? DeviceName { get; set; }

        [Column("aaguid")]
        public Guid AaGuid { get; set; }

        [Column("lastused_utc")]
        public DateTime? LastUsedAt { get; set; }

        [Column("prfenabled")]
        public bool PrfEnabled { get; set; }

        [Column("prfsalt")]
        public byte[]? PrfSalt { get; set; }

        [MaxLength(50)]
        [Column("transports")]
        public string? Transports { get; set; }
    }
}
