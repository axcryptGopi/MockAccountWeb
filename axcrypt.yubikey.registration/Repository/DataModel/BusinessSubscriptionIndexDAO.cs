using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    [Table("BusinessSubscriptionIndex")]
    public class BusinessSubscriptionIndexDAO : BaseDAO
    {
        [Column("bus_subs_id")]
        public string? BusinessSubscriptionId { get; set; }

        [Column("email")]
        public string? Email { get; set; }
    }
}
