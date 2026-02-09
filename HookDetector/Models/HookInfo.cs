using System.IO;

namespace HookDetector.Models;

public enum HookType
{
    Keyboard,
    Mouse,
    LowLevelKeyboard,
    LowLevelMouse,
    CallWndProc,
    GetMessage,
    Debug,
    Shell,
    CBT,
    MsgFilter,
    JournalRecord,
    JournalPlayback,
    ForegroundIdle,
    SysMsgFilter,
    Unknown
}

public class HookInfo
{
    public int HookId { get; set; }
    public HookType Type { get; set; }
    public string TypeName => Type.ToString();
    public int ThreadId { get; set; }
    public IntPtr HookHandle { get; set; }
    public string ModulePath { get; set; } = string.Empty;
    public string ModuleName => string.IsNullOrEmpty(ModulePath) ? "Unknown" : Path.GetFileName(ModulePath);
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public bool IsGlobalHook { get; set; }
    public DateTime DetectedAt { get; set; } = DateTime.Now;

    public string Description => IsGlobalHook ? "Global (System-wide)" : $"Thread: {ThreadId}";
}

public class ProcessInfo
{
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public string WindowTitle { get; set; } = string.Empty;
    public DateTime StartTime { get; set; }
    public long MemoryUsageMB { get; set; }
    public string CommandLine { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public List<HookInfo> Hooks { get; set; } = new();
    public List<NetworkConnection> NetworkConnections { get; set; } = new();
    public List<FileHandleInfo> FileHandles { get; set; } = new();
    public int HookCount => Hooks.Count;
    public int ConnectionCount => NetworkConnections.Count;
    public int FileHandleCount => FileHandles.Count;
    public bool HasExternalConnections => NetworkConnections.Any(c => !c.IsLocalhost);

    /// <summary>
    /// Indicates whether the process is currently suspended.
    /// Set by the ViewModel or service layer when scanning.
    /// </summary>
    public bool IsSuspended { get; set; }

    /// <summary>
    /// Indicates whether the process is blocked according to AppSettings.
    /// Set by the ViewModel or service layer when scanning.
    /// </summary>
    public bool IsBlocked { get; set; }
}

public class NetworkConnection
{
    public int ProcessId { get; set; }
    public string LocalAddress { get; set; } = string.Empty;
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string State { get; set; } = string.Empty;
    public string Protocol { get; set; } = "TCP";
    public bool IsLocalhost => RemoteAddress == "127.0.0.1" || RemoteAddress == "::1" || RemoteAddress == "0.0.0.0";
    public string DisplayAddress => $"{RemoteAddress}:{RemotePort}";
}

public class FileHandleInfo
{
    public int ProcessId { get; set; }
    public string HandleType { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string FileName => string.IsNullOrEmpty(FilePath) ? "Unknown" : Path.GetFileName(FilePath);
    public string AccessMode { get; set; } = string.Empty;
}

public class HookGroup
{
    public HookType Type { get; set; }
    public string TypeName => Type.ToString();
    public string Icon => Type switch
    {
        HookType.Keyboard or HookType.LowLevelKeyboard => "Keyboard",
        HookType.Mouse or HookType.LowLevelMouse => "Mouse",
        _ => "Monitor"
    };
    public List<HookInfo> Hooks { get; set; } = new();
    public int Count => Hooks.Count;
    public string Description => Type switch
    {
        HookType.LowLevelKeyboard => "Monitors all keyboard input system-wide",
        HookType.LowLevelMouse => "Monitors all mouse input system-wide",
        HookType.Keyboard => "Monitors keyboard messages for a thread",
        HookType.Mouse => "Monitors mouse messages for a thread",
        HookType.CallWndProc => "Monitors messages before window procedures",
        HookType.GetMessage => "Monitors messages retrieved by GetMessage",
        HookType.Shell => "Monitors shell events and notifications",
        HookType.CBT => "Monitors computer-based training events",
        HookType.Debug => "Monitors debug information",
        _ => "System hook"
    };
}
