using CloudAuditor.Models;

namespace CloudAuditor.Checks;

public interface ISecurityCheck
{
    string Name { get; }
    IReadOnlyList<Finding> Run(Inventory inventory);
}