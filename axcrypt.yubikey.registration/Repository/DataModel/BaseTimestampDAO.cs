using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    public class BaseTimestampDAO
    {
        [Column("created")]
        public DateTime Created { get; set; } = DateTime.MinValue;

        [Column("updated")]
        public DateTime? Updated { get; set; } = DateTime.MinValue;

        [Column("deleted")]
        public DateTime? Deleted { get; set; }
    }
}