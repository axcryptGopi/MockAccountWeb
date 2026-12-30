namespace axcrypt.yubikey.registration.Services.Interfaces
{
    public interface IApprovedSecurityKeys
    {
        string RejectedMessage { get; }

        string GetModelName(Guid aaGuid);

        bool IsApproved(Guid aaGuid, byte[] attestationObject);
    }
}
