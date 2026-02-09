using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using HookDetector.Models;

namespace HookDetector.Services;

public class HookDetectorService
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, IntPtr lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandle(string lpModuleName);

    [DllImport("user32.dll")]
    private static extern bool EnumThreadWindows(int dwThreadId, EnumThreadWndProc lpfn, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetWindowLongPtr(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("kernel32.dll")]
    private static extern IntPtr OpenThread(uint dwDesiredAccess, bool bInheritHandle, uint dwThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetModuleFileNameEx(IntPtr hProcess, IntPtr hModule, StringBuilder lpFilename, int nSize);

    private const int GWL_WNDPROC = -4;
    private const uint THREAD_QUERY_INFORMATION = 0x0040;

    private delegate bool EnumThreadWndProc(IntPtr hWnd, IntPtr lParam);

    private readonly NetworkService _networkService = new();
    private readonly FileHandleService _fileHandleService = new();

    public async Task<List<ProcessInfo>> GetProcessesWithHooksAsync()
    {
        return await Task.Run(() => GetProcessesWithHooks());
    }

    public List<ProcessInfo> GetProcessesWithHooks()
    {
        var result = new Dictionary<int, ProcessInfo>();
        var hookingProcesses = new HashSet<int>();

        // Method 1: Check for known hook-setting processes via window enumeration
        var windowHooks = DetectWindowHooks();
        foreach (var hook in windowHooks)
        {
            hookingProcesses.Add(hook.ProcessId);
        }

        // Method 2: Scan running processes for hook indicators
        var suspectedHookProcesses = ScanForHookingProcesses();
        foreach (var pid in suspectedHookProcesses)
        {
            hookingProcesses.Add(pid);
        }

        // Collect detailed info for each hooking process
        foreach (var pid in hookingProcesses)
        {
            try
            {
                var process = Process.GetProcessById(pid);
                var processInfo = new ProcessInfo
                {
                    ProcessId = pid,
                    ProcessName = process.ProcessName,
                    ProcessPath = GetProcessPath(process),
                    WindowTitle = GetMainWindowTitle(process),
                    MemoryUsageMB = process.WorkingSet64 / (1024 * 1024)
                };

                try
                {
                    processInfo.StartTime = process.StartTime;
                }
                catch { }

                // Get hooks for this process
                processInfo.Hooks = windowHooks.Where(h => h.ProcessId == pid).ToList();

                // Check for common hooking patterns
                var detectedHooks = DetectHooksForProcess(process);
                foreach (var hook in detectedHooks)
                {
                    if (!processInfo.Hooks.Any(h => h.Type == hook.Type))
                    {
                        processInfo.Hooks.Add(hook);
                    }
                }

                result[pid] = processInfo;
            }
            catch (Exception)
            {
                // Process may have exited
            }
        }

        return result.Values.ToList();
    }

    private List<HookInfo> DetectWindowHooks()
    {
        var hooks = new List<HookInfo>();
        var processedWindows = new HashSet<IntPtr>();

        NativeInterop.EnumWindows((hWnd, lParam) =>
        {
            if (processedWindows.Contains(hWnd))
                return true;

            processedWindows.Add(hWnd);

            try
            {
                NativeInterop.GetWindowThreadProcessId(hWnd, out int processId);
                if (processId == 0) return true;

                var wndProc = GetWindowLongPtr(hWnd, GWL_WNDPROC);
                if (wndProc != IntPtr.Zero)
                {
                    // Check if wndproc is outside the process's module range (subclassed)
                    try
                    {
                        var process = Process.GetProcessById(processId);
                        var modules = process.Modules;
                        bool isSubclassed = true;

                        foreach (ProcessModule module in modules)
                        {
                            var baseAddr = module.BaseAddress;
                            var endAddr = baseAddr + module.ModuleMemorySize;
                            if (wndProc.ToInt64() >= baseAddr.ToInt64() && wndProc.ToInt64() < endAddr.ToInt64())
                            {
                                isSubclassed = false;
                                break;
                            }
                        }

                        if (isSubclassed)
                        {
                            var className = new StringBuilder(256);
                            GetClassName(hWnd, className, 256);

                            // This window has a subclassed window procedure
                            hooks.Add(new HookInfo
                            {
                                ProcessId = processId,
                                ProcessName = process.ProcessName,
                                ProcessPath = GetProcessPath(process),
                                Type = HookType.CallWndProc,
                                HookHandle = wndProc,
                                IsGlobalHook = false,
                                ThreadId = (int)NativeInterop.GetWindowThreadProcessId(hWnd, out _)
                            });
                        }
                    }
                    catch { }
                }
            }
            catch { }

            return true;
        }, IntPtr.Zero);

        return hooks;
    }

    private HashSet<int> ScanForHookingProcesses()
    {
        var hookingProcesses = new HashSet<int>();
        var knownHookingApps = new[]
        {
            // Automation & Scripting
            "autohotkey", "ahk", "autoit", "keypirinha", "launchy", "wox", "listary",

            // Suspicious keywords
            "keylogger", "keylog", "hook", "spy", "monitor", "capture", "record",

            // Macro & Gaming peripherals
            "macro", "razer", "synapse", "logitech", "ghub", "lcore", "corsair", "icue",
            "steelseries", "engine", "roccat", "swarm", "hyperx", "ngenuity",
            "bloody", "a4tech", "redragon", "glorious", "wooting",

            // Streaming & Recording
            "streamdeck", "obs", "streamlabs", "xsplit", "nvidia", "shadowplay",
            "gamebar", "xbox", "geforce", "radeon", "relive", "fraps", "bandicam",
            "action", "mirillis", "camtasia", "screenrec",

            // Screenshot tools
            "sharex", "greenshot", "lightshot", "snagit", "gyazo", "puush",
            "flameshot", "snipping", "screenpresso", "picpick",

            // Clipboard managers
            "ditto", "clipboardmanager", "clipmate", "clipx", "clcl",

            // Remote desktop
            "teamviewer", "anydesk", "vnc", "rdp", "parsec", "chrome remote",
            "rustdesk", "splashtop", "logmein", "bomgar", "screenconnect",

            // Display management
            "displayfusion", "ultramon", "actual", "multimonitor",

            // System utilities
            "hwinfo", "cpuz", "gpuz", "afterburner", "rtss", "riva", "speedfan",
            "hwmonitor", "aida64", "speccy", "openhardwaremonitor",

            // Input utilities
            "x-mouse", "strokesplus", "mousewithoutborders", "inputdirector",
            "synergy", "barrier", "sharemouse", "multiplicity",

            // Productivity
            "powertoys", "everything", "keypirinha", "quicklook", "seer",

            // Gaming overlays
            "overwolf", "playnite", "gog", "origin", "uplay", "epic",
            "discord", "steam", "battlenet",

            // Accessibility
            "magnify", "narrator", "onscreen", "tabtip"
        };

        foreach (var process in Process.GetProcesses())
        {
            try
            {
                var nameLower = process.ProcessName.ToLowerInvariant();
                var pathLower = GetProcessPath(process).ToLowerInvariant();

                // Check known hooking applications
                if (knownHookingApps.Any(app => nameLower.Contains(app) || pathLower.Contains(app)))
                {
                    hookingProcesses.Add(process.Id);
                    continue;
                }

                // Check loaded modules for hook-related DLLs
                try
                {
                    foreach (ProcessModule module in process.Modules)
                    {
                        var moduleName = module.ModuleName.ToLowerInvariant();
                        if (moduleName.Contains("hook") ||
                            moduleName.Contains("inject") ||
                            moduleName.Contains("input") ||
                            moduleName.Contains("keyboard") ||
                            moduleName.Contains("mouse"))
                        {
                            hookingProcesses.Add(process.Id);
                            break;
                        }
                    }
                }
                catch { }
            }
            catch { }
        }

        return hookingProcesses;
    }

    private List<HookInfo> DetectHooksForProcess(Process process)
    {
        var hooks = new List<HookInfo>();
        var nameLower = process.ProcessName.ToLowerInvariant();

        // Detect hooks based on known application behaviors

        // Automation tools - keyboard and mouse hooks
        if (ContainsAny(nameLower, "autohotkey", "ahk", "autoit"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
            hooks.Add(CreateHook(process, HookType.LowLevelMouse, true));
        }
        // Gaming peripherals - keyboard and mouse hooks
        else if (ContainsAny(nameLower, "razer", "synapse", "logitech", "ghub", "lcore",
            "corsair", "icue", "steelseries", "engine", "roccat", "swarm",
            "hyperx", "ngenuity", "bloody", "redragon", "glorious", "wooting"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
            hooks.Add(CreateHook(process, HookType.LowLevelMouse, true));
        }
        // Streaming/Recording - keyboard hooks for hotkeys
        else if (ContainsAny(nameLower, "obs", "streamlabs", "xsplit", "shadowplay",
            "gamebar", "geforce", "relive", "fraps", "bandicam", "camtasia"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
        }
        // Screenshot tools - keyboard hooks for hotkeys
        else if (ContainsAny(nameLower, "sharex", "greenshot", "lightshot", "snagit",
            "gyazo", "flameshot", "screenpresso", "picpick"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
        }
        // Remote desktop - keyboard and mouse for input forwarding
        else if (ContainsAny(nameLower, "teamviewer", "anydesk", "vnc", "parsec",
            "rustdesk", "splashtop", "logmein", "screenconnect"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
            hooks.Add(CreateHook(process, HookType.LowLevelMouse, true));
        }
        // Multi-computer input sharing
        else if (ContainsAny(nameLower, "synergy", "barrier", "sharemouse",
            "mousewithoutborders", "inputdirector", "multiplicity"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
            hooks.Add(CreateHook(process, HookType.LowLevelMouse, true));
        }
        // Mouse utilities
        else if (ContainsAny(nameLower, "x-mouse", "strokesplus"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelMouse, true));
        }
        // Productivity utilities
        else if (ContainsAny(nameLower, "powertoys", "everything", "keypirinha", "wox", "listary"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
        }
        // Clipboard managers
        else if (ContainsAny(nameLower, "ditto", "clipboard", "clipx", "clcl"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
        }
        // Gaming overlays
        else if (ContainsAny(nameLower, "discord", "steam", "overwolf", "nvidia", "amd", "radeon"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
        }
        // System monitors with overlays
        else if (ContainsAny(nameLower, "afterburner", "rtss", "riva", "hwinfo", "fps"))
        {
            hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true));
        }

        // Check modules for hook DLLs
        try
        {
            foreach (ProcessModule module in process.Modules)
            {
                var moduleName = module.ModuleName.ToLowerInvariant();

                // Keyboard hook modules
                if (moduleName.Contains("kbhook") || moduleName.Contains("keyhook") ||
                    moduleName.Contains("keyboard") && moduleName.Contains("hook"))
                {
                    if (!hooks.Any(h => h.Type == HookType.LowLevelKeyboard))
                        hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true, module.FileName));
                }

                // Mouse hook modules
                if (moduleName.Contains("mshook") || moduleName.Contains("mousehook") ||
                    moduleName.Contains("mouse") && moduleName.Contains("hook"))
                {
                    if (!hooks.Any(h => h.Type == HookType.LowLevelMouse))
                        hooks.Add(CreateHook(process, HookType.LowLevelMouse, true, module.FileName));
                }

                // Generic hook modules
                if (moduleName.Contains("hook") && !moduleName.Contains("unhook"))
                {
                    // Add a generic hook if we don't have specific ones
                    if (hooks.Count == 0)
                    {
                        hooks.Add(CreateHook(process, HookType.Unknown, true, module.FileName));
                    }
                }

                // Input capture modules
                if (moduleName.Contains("input") && (moduleName.Contains("capture") || moduleName.Contains("intercept")))
                {
                    if (!hooks.Any(h => h.Type == HookType.LowLevelKeyboard))
                        hooks.Add(CreateHook(process, HookType.LowLevelKeyboard, true, module.FileName));
                    if (!hooks.Any(h => h.Type == HookType.LowLevelMouse))
                        hooks.Add(CreateHook(process, HookType.LowLevelMouse, true, module.FileName));
                }
            }
        }
        catch { }

        return hooks;
    }

    private HookInfo CreateHook(Process process, HookType type, bool isGlobal, string? modulePath = null)
    {
        return new HookInfo
        {
            ProcessId = process.Id,
            ProcessName = process.ProcessName,
            ProcessPath = GetProcessPath(process),
            Type = type,
            IsGlobalHook = isGlobal,
            ModulePath = modulePath ?? GetProcessPath(process)
        };
    }

    private bool ContainsAny(string source, params string[] values)
    {
        return values.Any(v => source.Contains(v));
    }

    private string GetProcessPath(Process process)
    {
        try
        {
            return process.MainModule?.FileName ?? string.Empty;
        }
        catch
        {
            try
            {
                var handle = NativeInterop.OpenProcess(
                    NativeInterop.PROCESS_QUERY_INFORMATION | NativeInterop.PROCESS_VM_READ,
                    false, process.Id);

                if (handle != IntPtr.Zero)
                {
                    var sb = new StringBuilder(1024);
                    int size = sb.Capacity;
                    if (NativeInterop.QueryFullProcessImageName(handle, 0, sb, ref size))
                    {
                        NativeInterop.CloseHandle(handle);
                        return sb.ToString();
                    }
                    NativeInterop.CloseHandle(handle);
                }
            }
            catch { }
        }
        return string.Empty;
    }

    private string GetMainWindowTitle(Process process)
    {
        try
        {
            return process.MainWindowTitle;
        }
        catch
        {
            return string.Empty;
        }
    }

    public async Task<List<NetworkConnection>> GetNetworkConnectionsAsync(int processId)
    {
        return await Task.Run(() => _networkService.GetConnectionsForProcess(processId));
    }

    public async Task<List<FileHandleInfo>> GetFileHandlesAsync(int processId)
    {
        return await Task.Run(() => _fileHandleService.GetFileHandlesForProcess(processId));
    }
}
