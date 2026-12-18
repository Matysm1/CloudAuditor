using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using CloudAuditor;
using CloudAuditor.Checks;
using CloudAuditor.Models;
using CloudAuditor.Reports;

var path = args.Length > 0 ? args[0] : "inventory.json";
if (args.Length == 0 && RunPython("collect.py", "") != 0)
    path = "inventory.sample.json";

var json = File.ReadAllText(path);
var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
var inventory = JsonSerializer.Deserialize<Inventory>(json, options)!;

var scanner = new Scanner(new ISecurityCheck[]
{
    new PublicStorageCheck(),
    new OpenNsgRuleCheck(),
    new IamCheck(),
    new EncryptionCheck()
});

var result = scanner.Run(inventory, path);

JsonReportWriter.Write(result, "report.json");

if (!args.Contains("--no-viewer"))
    RunPython("viewer.py", Path.GetFullPath("report.json"), true);
return result.Findings.Any(f => f.Severity >= Severity.High) ? 1 : 0;

static int RunPython(string script, string arg, bool gui = false)
{
    foreach (var python in gui ? new[] { "pythonw", "pyw" } : new[] { "python", "py" })
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(python,
                $"\"{Path.Combine(AppContext.BaseDirectory, script)}\" \"{arg}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = !gui,
                RedirectStandardOutput = !gui,
                RedirectStandardError = !gui,
                WorkingDirectory = AppContext.BaseDirectory
            })!;
            if (!gui)
            {
                p.StandardInput.Close();
                File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "collect.log"),
                    p.StandardError.ReadToEnd());
            }
            p.WaitForExit();
            return p.ExitCode;
        }
        catch (Win32Exception) { }
    }
    return -1;
}