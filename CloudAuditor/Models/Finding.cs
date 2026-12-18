namespace CloudAuditor.Models;

public record Finding(
    string Id,
    string Title,
    string Resource,
    Severity Severity,
    string Description,
    string Fix
);