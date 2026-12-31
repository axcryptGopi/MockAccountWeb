using System.ComponentModel.DataAnnotations.Schema;

namespace AxCrypt.Authenticator.Fido2.Models
{
    public abstract class BaseTimestamp
    {
        [Column("created")]
        public DateTime Created { get; set; }

        [Column("updated")]
        public DateTime? Updated { get; set; }

        [Column("deleted")]
        public DateTime? Deleted { get; set; }
    }
}
