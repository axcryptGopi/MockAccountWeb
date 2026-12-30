using System.ComponentModel.DataAnnotations;

namespace axcrypt.yubikey.registration.Model;

public class RenameKeyRequest
{
    [Required, EmailAddress]
    public string UserEmail { get; set; } = string.Empty;

    [Required, MaxLength(100)]
    public string DeviceName { get; set; } = string.Empty;
}
