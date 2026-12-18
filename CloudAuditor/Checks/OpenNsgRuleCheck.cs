using CloudAuditor.Models;

namespace CloudAuditor.Checks;

public class OpenNsgRuleCheck : ISecurityCheck
{
    public string Name => "Open NSG rules";

    private static readonly string[] OpenSources = { "0.0.0.0/0", "*", "Internet" };
    private static readonly string[] RiskyPorts = { "22", "3389", "*" };

    public IReadOnlyList<Finding> Run(Inventory inventory)
    {
        return inventory.NsgRules
            .Where(r => r.Direction == "Inbound"
                     && r.Access == "Allow"
                     && OpenSources.Contains(r.Source)
                     && RiskyPorts.Contains(r.Port))
            .Select(r => new Finding(
                Id: "NET-001",
                Title: r.Port switch
                {
                    "22" => "SSH open to the internet",
                    "3389" => "RDP open to the internet",
                    _ => "All ports open to the internet"
                },
                Resource: $"{r.Nsg} / {r.Name} (port {r.Port}, source {r.Source})",
                Severity: Severity.High,
                Description: "Anyone on the internet can try to connect to this port.",
                Fix: "Restrict the source to your own IP range."))
            .ToList();
    }
}