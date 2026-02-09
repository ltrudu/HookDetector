using System.IO;
using System.Text.Json;

namespace HookDetector.Models;

public class AppSettings
{
    private static readonly string SettingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "HookDetector",
        "settings.json"
    );

    public bool SuppressKillWarning { get; set; }
    public bool SuppressSuspendWarning { get; set; }
    public bool SuppressResumeWarning { get; set; }
    public bool SuppressBlockWarning { get; set; }
    public bool SuppressUnblockWarning { get; set; }
    public List<string> BlockedProcessNames { get; set; } = new();
    public List<string> BlockedProcessPaths { get; set; } = new();

    private static AppSettings? _instance;
    public static AppSettings Instance => _instance ??= Load();

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                var json = File.ReadAllText(SettingsPath);
                return JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
            }
        }
        catch { }
        return new AppSettings();
    }

    public void Save()
    {
        try
        {
            var directory = Path.GetDirectoryName(SettingsPath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(SettingsPath, json);
        }
        catch { }
    }

    public bool IsProcessBlocked(string processName, string processPath)
    {
        return BlockedProcessNames.Contains(processName, StringComparer.OrdinalIgnoreCase) ||
               BlockedProcessPaths.Contains(processPath, StringComparer.OrdinalIgnoreCase);
    }

    public void BlockProcess(string processName, string processPath)
    {
        if (!string.IsNullOrEmpty(processPath) && !BlockedProcessPaths.Contains(processPath, StringComparer.OrdinalIgnoreCase))
        {
            BlockedProcessPaths.Add(processPath);
        }
        else if (!string.IsNullOrEmpty(processName) && !BlockedProcessNames.Contains(processName, StringComparer.OrdinalIgnoreCase))
        {
            BlockedProcessNames.Add(processName);
        }
        Save();
    }

    public void UnblockProcess(string processName, string processPath)
    {
        BlockedProcessNames.RemoveAll(n => n.Equals(processName, StringComparison.OrdinalIgnoreCase));
        BlockedProcessPaths.RemoveAll(p => p.Equals(processPath, StringComparison.OrdinalIgnoreCase));
        Save();
    }
}
