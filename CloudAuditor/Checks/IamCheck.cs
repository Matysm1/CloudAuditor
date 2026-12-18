using CloudAuditor.Models;

namespace CloudAuditor.Checks;

public class IamCheck : ISecurityCheck
{
    public string Name => "Too many Owners";

    private const int MaxOwners = 3;

    public IReadOnlyList<Finding> Run(Inventory inventory)
    {
        var owners = inventory.RoleAssignments
            .Count(r => r.Role == "Owner" && r.Scope == "subscription");

        if (owners <= MaxOwners)
            return new List<Finding>();

        return new List<Finding>
        {
            new Finding(
                Id: "IAM-001",
                Title: $"Too many subscription Owners ({owners} found)",
                Resource: "subscription",
                Severity: Severity.High,
                Description: "Owners have full control, so each extra one raises the risk.",
                Fix: "Keep 2-3 Owners and use Contributor or Reader for the rest.")
        };
    }
}