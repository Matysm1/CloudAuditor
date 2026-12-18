using CloudAuditor.Models;

namespace CloudAuditor.Checks;

public class EncryptionCheck : ISecurityCheck
{
    public string Name => "Encryption and transport security";

    public IReadOnlyList<Finding> Run(Inventory inventory)
    {
        var findings = new List<Finding>();

        findings.AddRange(inventory.StorageAccounts
            .Where(s => !s.HttpsOnly)
            .Select(s => new Finding(
                Id: "STG-002",
                Title: "HTTPS-only disabled",
                Resource: $"storage/{s.Name}",
                Severity: Severity.Medium,
                Description: "Data can be sent over unencrypted HTTP.",
                Fix: "Enable \"Secure transfer required\".")));

        findings.AddRange(inventory.Disks
            .Where(d => !d.Encrypted)
            .Select(d => new Finding(
                Id: "ENC-001",
                Title: "Disk not encrypted",
                Resource: $"disk/{d.Name}",
                Severity: Severity.Medium,
                Description: "Data on this disk is stored unencrypted.",
                Fix: "Enable disk encryption.")));

        return findings;
    }
}