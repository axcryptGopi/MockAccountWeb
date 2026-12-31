using AxCrypt.Authenticator.Fido2.Models.Enums;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace AxCrypt.Authenticator.Fido2.Models
{
    [Table("FIDOAuthenticatorType")]
    public class FIDOAuthenticatorType : BaseTimestamp
    {
        [Key]
        [DatabaseGenerated(DatabaseGeneratedOption.None)]
        [Column("id")]
        public FIDOAuthenticatorTypeId Id { get; set; }

        [Required]
        [MaxLength(50)]
        [Column("name")]
        public string Name { get; set; } = string.Empty;
    }
}
