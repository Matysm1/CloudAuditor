namespace CloudAuditor.Models;

public record StorageAccount(string Name, bool AllowBlobPublicAccess, bool HttpsOnly);
public record NsgRule(string Nsg, string Name, string Port, string Source, string Access, string Direction);
public record RoleAssignment(string Principal, string Role, string Scope);
public record Disk(string Name, bool Encrypted);

public record Inventory(
    string CollectedAt,
    List<StorageAccount> StorageAccounts,
    List<NsgRule> NsgRules,
    List<RoleAssignment> RoleAssignments,
    List<Disk> Disks
);