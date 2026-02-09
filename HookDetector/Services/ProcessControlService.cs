using System.Diagnostics;
using System.Runtime.InteropServices;
using HookDetector.Models;

namespace HookDetector.Services;

public class ProcessControlService
{
    [DllImport("ntdll.dll", SetLastError = true)]
    private static extern uint NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = true)]
    private static extern uint NtResumeProcess(IntPtr processHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint processAccess, bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private const uint PROCESS_SUSPEND_RESUME = 0x0800;
    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_ALL_ACCESS = 0x1F0FFF;

    public enum ProcessControlResult
    {
        Success,
        AccessDenied,
        ProcessNotFound,
        Failed
    }

    public ProcessControlResult KillProcess(int processId)
    {
        try
        {
            var process = Process.GetProcessById(processId);
            process.Kill();
            process.WaitForExit(3000);
            return ProcessControlResult.Success;
        }
        catch (ArgumentException)
        {
            return ProcessControlResult.ProcessNotFound;
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 5)
        {
            return ProcessControlResult.AccessDenied;
        }
        catch
        {
            return ProcessControlResult.Failed;
        }
    }

    public ProcessControlResult SuspendProcess(int processId)
    {
        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, processId);
            if (handle == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == 5) return ProcessControlResult.AccessDenied;
                if (error == 87) return ProcessControlResult.ProcessNotFound;
                return ProcessControlResult.Failed;
            }

            uint result = NtSuspendProcess(handle);
            return result == 0 ? ProcessControlResult.Success : ProcessControlResult.Failed;
        }
        catch (ArgumentException)
        {
            return ProcessControlResult.ProcessNotFound;
        }
        catch
        {
            return ProcessControlResult.Failed;
        }
        finally
        {
            if (handle != IntPtr.Zero)
                CloseHandle(handle);
        }
    }

    public ProcessControlResult ResumeProcess(int processId)
    {
        IntPtr handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, processId);
            if (handle == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == 5) return ProcessControlResult.AccessDenied;
                if (error == 87) return ProcessControlResult.ProcessNotFound;
                return ProcessControlResult.Failed;
            }

            uint result = NtResumeProcess(handle);
            return result == 0 ? ProcessControlResult.Success : ProcessControlResult.Failed;
        }
        catch (ArgumentException)
        {
            return ProcessControlResult.ProcessNotFound;
        }
        catch
        {
            return ProcessControlResult.Failed;
        }
        finally
        {
            if (handle != IntPtr.Zero)
                CloseHandle(handle);
        }
    }

    public bool IsProcessSuspended(int processId)
    {
        try
        {
            var process = Process.GetProcessById(processId);
            foreach (ProcessThread thread in process.Threads)
            {
                if (thread.ThreadState != System.Diagnostics.ThreadState.Wait ||
                    thread.WaitReason != ThreadWaitReason.Suspended)
                {
                    return false;
                }
            }
            return process.Threads.Count > 0;
        }
        catch
        {
            return false;
        }
    }
}

public class HookBlockerService : IDisposable
{
    private readonly ProcessControlService _processControl;
    private System.Threading.Timer? _monitorTimer;
    private bool _isBlocking;
    private readonly object _lock = new();

    public event EventHandler<BlockedProcessEventArgs>? ProcessBlocked;

    public bool IsBlocking
    {
        get { lock (_lock) return _isBlocking; }
        private set { lock (_lock) _isBlocking = value; }
    }

    public HookBlockerService()
    {
        _processControl = new ProcessControlService();
    }

    public void StartBlocking()
    {
        if (IsBlocking) return;

        IsBlocking = true;
        _monitorTimer = new System.Threading.Timer(MonitorProcesses, null, 0, 2000); // Check every 2 seconds
    }

    public void StopBlocking()
    {
        IsBlocking = false;
        _monitorTimer?.Dispose();
        _monitorTimer = null;
    }

    private void MonitorProcesses(object? state)
    {
        if (!IsBlocking) return;

        var settings = AppSettings.Instance;
        if (settings.BlockedProcessPaths.Count == 0 && settings.BlockedProcessNames.Count == 0)
            return;

        try
        {
            foreach (var process in Process.GetProcesses())
            {
                try
                {
                    string processPath = string.Empty;
                    try
                    {
                        processPath = process.MainModule?.FileName ?? string.Empty;
                    }
                    catch { }

                    if (settings.IsProcessBlocked(process.ProcessName, processPath))
                    {
                        // Kill the blocked process
                        var result = _processControl.KillProcess(process.Id);
                        if (result == ProcessControlService.ProcessControlResult.Success)
                        {
                            ProcessBlocked?.Invoke(this, new BlockedProcessEventArgs
                            {
                                ProcessName = process.ProcessName,
                                ProcessPath = processPath,
                                ProcessId = process.Id,
                                Action = "Terminated"
                            });
                        }
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    public void Dispose()
    {
        StopBlocking();
    }
}

public class BlockedProcessEventArgs : EventArgs
{
    public string ProcessName { get; set; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string Action { get; set; } = string.Empty;
}
