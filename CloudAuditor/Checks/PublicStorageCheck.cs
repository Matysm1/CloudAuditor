using CloudAuditor.Models;

namespace CloudAuditor.Checks;

public class PublicStorageCheck : ISecurityCheck
{
    public string Name => "Public storage";

    public IReadOnlyList<Finding> Run(Inventory inventory)
    {
        return inventory.StorageAccounts
            .Where(s => s.AllowBlobPublicAccess)
            .Select(s => new Finding(
                Id: "STG-001",
                Title: "Public blob access enabled",
                Resource: $"storage/{s.Name}",
                Severity: Severity.Critical,
                Description: "Anyone on the internet can read files in this account.",
                Fix: "Set AllowBlobPublicAccess = false."))
            .ToList();
    }
}