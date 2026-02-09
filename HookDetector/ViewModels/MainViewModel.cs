using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows.Input;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using HookDetector.Models;
using HookDetector.Services;
using HookDetector.Views;

namespace HookDetector.ViewModels;

public partial class MainViewModel : ObservableObject
{
    private readonly HookDetectorService _hookDetectorService;
    private readonly NetworkService _networkService;
    private readonly FileHandleService _fileHandleService;
    private readonly ProcessControlService _processControlService;
    private readonly HookBlockerService _hookBlockerService;

    [ObservableProperty]
    private bool _isLoading;

    [ObservableProperty]
    private bool _isLoadingDetails;

    [ObservableProperty]
    private string _statusMessage = "Ready";

    [ObservableProperty]
    private string _lastScanTime = "Never";

    [ObservableProperty]
    private int _totalHooks;

    [ObservableProperty]
    private int _totalProcesses;

    [ObservableProperty]
    private int _externalConnections;

    [ObservableProperty]
    private ProcessInfo? _selectedProcess;

    [ObservableProperty]
    private HookGroup? _selectedHookGroup;

    [ObservableProperty]
    private ObservableCollection<HookGroup> _hookGroups = new();

    [ObservableProperty]
    private ObservableCollection<ProcessInfo> _processes = new();

    [ObservableProperty]
    private ObservableCollection<ProcessInfo> _filteredProcesses = new();

    private List<ProcessInfo> _allProcesses = new();

    [ObservableProperty]
    private ObservableCollection<NetworkConnection> _selectedProcessConnections = new();

    [ObservableProperty]
    private ObservableCollection<FileHandleInfo> _selectedProcessFileHandles = new();

    [ObservableProperty]
    private bool _isBlockingEnabled;

    public MainViewModel()
    {
        _hookDetectorService = new HookDetectorService();
        _networkService = new NetworkService();
        _fileHandleService = new FileHandleService();
        _processControlService = new ProcessControlService();
        _hookBlockerService = new HookBlockerService();

        // Subscribe to blocker events
        _hookBlockerService.ProcessBlocked += OnProcessBlocked;
    }

    private void OnProcessBlocked(object? sender, BlockedProcessEventArgs e)
    {
        StatusMessage = $"Blocked process '{e.ProcessName}' (PID: {e.ProcessId}) was terminated.";
    }

    /// <summary>
    /// Checks if the selected process is currently suspended.
    /// </summary>
    public bool IsSelectedProcessSuspended
    {
        get
        {
            if (SelectedProcess == null) return false;
            return _processControlService.IsProcessSuspended(SelectedProcess.ProcessId);
        }
    }

    /// <summary>
    /// Checks if the selected process is currently blocked.
    /// </summary>
    public bool IsSelectedProcessBlocked
    {
        get
        {
            if (SelectedProcess == null) return false;
            return AppSettings.Instance.IsProcessBlocked(SelectedProcess.ProcessName, SelectedProcess.ProcessPath);
        }
    }

    [RelayCommand]
    private async Task ScanAsync()
    {
        if (IsLoading) return;

        IsLoading = true;
        StatusMessage = "Scanning for hooks...";

        try
        {
            // Clear previous results
            HookGroups.Clear();
            Processes.Clear();
            FilteredProcesses.Clear();
            _allProcesses.Clear();
            SelectedProcess = null;
            SelectedHookGroup = null;
            SelectedProcessConnections.Clear();
            SelectedProcessFileHandles.Clear();

            // Scan for processes with hooks
            var processes = await _hookDetectorService.GetProcessesWithHooksAsync();

            // Get network connections for each process
            StatusMessage = "Getting network connections...";
            var allConnections = _networkService.GetAllConnections();

            foreach (var process in processes)
            {
                process.NetworkConnections = allConnections
                    .Where(c => c.ProcessId == process.ProcessId)
                    .ToList();
            }

            // Group hooks by type
            var allHooks = processes.SelectMany(p => p.Hooks).ToList();
            var groups = allHooks
                .GroupBy(h => h.Type)
                .Select(g => new HookGroup
                {
                    Type = g.Key,
                    Hooks = g.ToList()
                })
                .OrderBy(g => g.Type)
                .ToList();

            foreach (var group in groups)
            {
                HookGroups.Add(group);
            }

            _allProcesses = processes.OrderBy(p => p.ProcessName).ToList();
            foreach (var process in _allProcesses)
            {
                // Set suspended and blocked state for each process
                process.IsSuspended = _processControlService.IsProcessSuspended(process.ProcessId);
                process.IsBlocked = AppSettings.Instance.IsProcessBlocked(process.ProcessName, process.ProcessPath);

                Processes.Add(process);
                FilteredProcesses.Add(process);
            }

            // Update statistics
            TotalHooks = allHooks.Count;
            TotalProcesses = processes.Count;
            ExternalConnections = processes.Sum(p => p.NetworkConnections.Count(c => !c.IsLocalhost));
            LastScanTime = DateTime.Now.ToString("HH:mm:ss");

            StatusMessage = $"Scan complete. Found {TotalHooks} hooks in {TotalProcesses} processes.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error: {ex.Message}";
        }
        finally
        {
            IsLoading = false;
        }
    }

    [RelayCommand]
    private async Task LoadProcessDetailsAsync()
    {
        if (SelectedProcess == null || IsLoadingDetails) return;

        IsLoadingDetails = true;
        SelectedProcessConnections.Clear();
        SelectedProcessFileHandles.Clear();

        try
        {
            // Load network connections
            var connections = await _hookDetectorService.GetNetworkConnectionsAsync(SelectedProcess.ProcessId);
            foreach (var conn in connections)
            {
                SelectedProcessConnections.Add(conn);
            }

            // Load file handles
            var handles = await _hookDetectorService.GetFileHandlesAsync(SelectedProcess.ProcessId);
            foreach (var handle in handles)
            {
                SelectedProcessFileHandles.Add(handle);
            }

            // Update the process info
            SelectedProcess.NetworkConnections = connections;
            SelectedProcess.FileHandles = handles;
        }
        catch (Exception)
        {
            // Process may have exited
        }
        finally
        {
            IsLoadingDetails = false;
        }
    }

    partial void OnSelectedProcessChanged(ProcessInfo? value)
    {
        if (value != null)
        {
            LoadProcessDetailsCommand.Execute(null);
        }
        // Notify that suspended/blocked state may have changed
        OnPropertyChanged(nameof(IsSelectedProcessSuspended));
        OnPropertyChanged(nameof(IsSelectedProcessBlocked));
    }

    partial void OnSelectedHookGroupChanged(HookGroup? value)
    {
        ApplyProcessFilter();
    }

    private void ApplyProcessFilter()
    {
        FilteredProcesses.Clear();
        SelectedProcess = null;

        if (SelectedHookGroup == null)
        {
            // No filter - show all processes
            foreach (var process in _allProcesses)
            {
                FilteredProcesses.Add(process);
            }
            StatusMessage = $"Showing all {_allProcesses.Count} processes with hooks.";
        }
        else
        {
            // Filter by selected hook type
            var filteredPids = SelectedHookGroup.Hooks.Select(h => h.ProcessId).Distinct().ToHashSet();
            var filtered = _allProcesses.Where(p => filteredPids.Contains(p.ProcessId)).ToList();

            foreach (var process in filtered)
            {
                FilteredProcesses.Add(process);
            }
            StatusMessage = $"Filtered: {filtered.Count} processes with {SelectedHookGroup.TypeName} hooks.";
        }
    }

    [RelayCommand]
    private void ClearFilter()
    {
        SelectedHookGroup = null;
    }

    [RelayCommand]
    private void Refresh()
    {
        ScanCommand.Execute(null);
    }

    [RelayCommand]
    private async Task ExportAsync()
    {
        // Export logic - creates a report
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Filter = "Text files (*.txt)|*.txt|All files (*.*)|*.*",
            DefaultExt = ".txt",
            FileName = $"HookReport_{DateTime.Now:yyyyMMdd_HHmmss}"
        };

        if (dialog.ShowDialog() == true)
        {
            await ExportReportAsync(dialog.FileName);
        }
    }

    private async Task ExportReportAsync(string filePath)
    {
        try
        {
            using var writer = new StreamWriter(filePath);
            await writer.WriteLineAsync("=== Hook Detector Report ===");
            await writer.WriteLineAsync($"Generated: {DateTime.Now}");
            await writer.WriteLineAsync($"Total Hooks: {TotalHooks}");
            await writer.WriteLineAsync($"Total Processes: {TotalProcesses}");
            await writer.WriteLineAsync($"External Connections: {ExternalConnections}");
            await writer.WriteLineAsync();

            await writer.WriteLineAsync("=== Hooks by Type ===");
            foreach (var group in HookGroups)
            {
                await writer.WriteLineAsync($"\n[{group.TypeName}] - {group.Count} hooks");
                await writer.WriteLineAsync($"Description: {group.Description}");
                foreach (var hook in group.Hooks)
                {
                    await writer.WriteLineAsync($"  - {hook.ProcessName} (PID: {hook.ProcessId})");
                    await writer.WriteLineAsync($"    Path: {hook.ProcessPath}");
                    await writer.WriteLineAsync($"    Global: {hook.IsGlobalHook}");
                }
            }

            await writer.WriteLineAsync("\n=== Processes with Hooks ===");
            foreach (var process in Processes)
            {
                await writer.WriteLineAsync($"\n[{process.ProcessName}] (PID: {process.ProcessId})");
                await writer.WriteLineAsync($"  Path: {process.ProcessPath}");
                await writer.WriteLineAsync($"  Memory: {process.MemoryUsageMB} MB");
                await writer.WriteLineAsync($"  Hooks: {process.HookCount}");
                await writer.WriteLineAsync($"  Network Connections: {process.ConnectionCount}");

                if (process.NetworkConnections.Any())
                {
                    await writer.WriteLineAsync("  Connections:");
                    foreach (var conn in process.NetworkConnections)
                    {
                        await writer.WriteLineAsync($"    {conn.Protocol} {conn.LocalAddress}:{conn.LocalPort} -> {conn.RemoteAddress}:{conn.RemotePort} ({conn.State})");
                    }
                }

                if (process.HasExternalConnections)
                {
                    await writer.WriteLineAsync("  *** HAS EXTERNAL CONNECTIONS ***");
                }
            }

            StatusMessage = $"Report exported to {filePath}";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Export failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task KillProcessAsync()
    {
        if (SelectedProcess == null) return;

        var settings = AppSettings.Instance;

        // Check if warning should be shown
        if (!settings.SuppressKillWarning)
        {
            var result = await WarningDialog.Show(
                null,
                "Kill Process",
                $"Are you sure you want to kill '{SelectedProcess.ProcessName}'?\n\nThis will PERMANENTLY terminate the process. Any unsaved data will be lost. The application may need to be restarted manually.",
                "KillProcess");

            if (!result.Proceed) return;

            if (result.DontShowAgain)
            {
                settings.SuppressKillWarning = true;
                settings.Save();
            }
        }

        var processId = SelectedProcess.ProcessId;
        var processName = SelectedProcess.ProcessName;
        var controlResult = _processControlService.KillProcess(processId);

        StatusMessage = controlResult switch
        {
            ProcessControlService.ProcessControlResult.Success => $"Process '{processName}' (PID: {processId}) was terminated.",
            ProcessControlService.ProcessControlResult.AccessDenied => $"Access denied. Cannot kill '{processName}'. Try running as Administrator.",
            ProcessControlService.ProcessControlResult.ProcessNotFound => $"Process '{processName}' (PID: {processId}) was not found. It may have already exited.",
            _ => $"Failed to kill process '{processName}'."
        };

        // Refresh the process list
        await ScanAsync();
    }

    [RelayCommand]
    private async Task SuspendProcessAsync()
    {
        if (SelectedProcess == null) return;

        var settings = AppSettings.Instance;

        // Check if warning should be shown
        if (!settings.SuppressSuspendWarning)
        {
            var result = await WarningDialog.Show(
                null,
                "Suspend Process",
                $"Are you sure you want to suspend '{SelectedProcess.ProcessName}'?\n\nThis will freeze the process. Its hooks will stop working but the process remains in memory. You can resume it later.",
                "SuspendProcess");

            if (!result.Proceed) return;

            if (result.DontShowAgain)
            {
                settings.SuppressSuspendWarning = true;
                settings.Save();
            }
        }

        var processId = SelectedProcess.ProcessId;
        var processName = SelectedProcess.ProcessName;
        var controlResult = _processControlService.SuspendProcess(processId);

        StatusMessage = controlResult switch
        {
            ProcessControlService.ProcessControlResult.Success => $"Process '{processName}' (PID: {processId}) was suspended.",
            ProcessControlService.ProcessControlResult.AccessDenied => $"Access denied. Cannot suspend '{processName}'. Try running as Administrator.",
            ProcessControlService.ProcessControlResult.ProcessNotFound => $"Process '{processName}' (PID: {processId}) was not found.",
            _ => $"Failed to suspend process '{processName}'."
        };

        // Refresh the process list
        await ScanAsync();
        OnPropertyChanged(nameof(IsSelectedProcessSuspended));
    }

    [RelayCommand]
    private async Task ResumeProcessAsync()
    {
        if (SelectedProcess == null) return;

        var settings = AppSettings.Instance;

        // Check if warning should be shown
        if (!settings.SuppressResumeWarning)
        {
            var result = await WarningDialog.Show(
                null,
                "Resume Process",
                $"Are you sure you want to resume '{SelectedProcess.ProcessName}'?\n\nThis will resume the suspended process. Its hooks will become active again.",
                "ResumeProcess");

            if (!result.Proceed) return;

            if (result.DontShowAgain)
            {
                settings.SuppressResumeWarning = true;
                settings.Save();
            }
        }

        var processId = SelectedProcess.ProcessId;
        var processName = SelectedProcess.ProcessName;
        var controlResult = _processControlService.ResumeProcess(processId);

        StatusMessage = controlResult switch
        {
            ProcessControlService.ProcessControlResult.Success => $"Process '{processName}' (PID: {processId}) was resumed.",
            ProcessControlService.ProcessControlResult.AccessDenied => $"Access denied. Cannot resume '{processName}'. Try running as Administrator.",
            ProcessControlService.ProcessControlResult.ProcessNotFound => $"Process '{processName}' (PID: {processId}) was not found.",
            _ => $"Failed to resume process '{processName}'."
        };

        OnPropertyChanged(nameof(IsSelectedProcessSuspended));
    }

    [RelayCommand]
    private async Task BlockProcessAsync()
    {
        if (SelectedProcess == null) return;

        var settings = AppSettings.Instance;

        // Check if warning should be shown
        if (!settings.SuppressBlockWarning)
        {
            var result = await WarningDialog.Show(
                null,
                "Block Process",
                $"Are you sure you want to block '{SelectedProcess.ProcessName}'?\n\nThis process will be automatically terminated whenever it starts. This persists across app restarts.",
                "BlockProcess");

            if (!result.Proceed) return;

            if (result.DontShowAgain)
            {
                settings.SuppressBlockWarning = true;
                settings.Save();
            }
        }

        var processName = SelectedProcess.ProcessName;
        var processPath = SelectedProcess.ProcessPath;

        settings.BlockProcess(processName, processPath);

        StatusMessage = $"Process '{processName}' has been added to the blocklist. It will be terminated if it starts.";
        OnPropertyChanged(nameof(IsSelectedProcessBlocked));
    }

    [RelayCommand]
    private async Task UnblockProcessAsync()
    {
        if (SelectedProcess == null) return;

        var settings = AppSettings.Instance;

        // Check if warning should be shown
        if (!settings.SuppressUnblockWarning)
        {
            var result = await WarningDialog.Show(
                null,
                "Unblock Process",
                $"Are you sure you want to unblock '{SelectedProcess.ProcessName}'?\n\nThis process will no longer be automatically terminated when it starts.",
                "UnblockProcess");

            if (!result.Proceed) return;

            if (result.DontShowAgain)
            {
                settings.SuppressUnblockWarning = true;
                settings.Save();
            }
        }

        var processName = SelectedProcess.ProcessName;
        var processPath = SelectedProcess.ProcessPath;

        settings.UnblockProcess(processName, processPath);

        StatusMessage = $"Process '{processName}' has been removed from the blocklist.";
        OnPropertyChanged(nameof(IsSelectedProcessBlocked));
    }

    [RelayCommand]
    private async Task ToggleSuspendProcessAsync()
    {
        if (SelectedProcess == null) return;

        if (SelectedProcess.IsSuspended)
        {
            await ResumeProcessAsync();
        }
        else
        {
            await SuspendProcessAsync();
        }
    }

    [RelayCommand]
    private async Task ToggleBlockProcessAsync()
    {
        if (SelectedProcess == null) return;

        if (SelectedProcess.IsBlocked)
        {
            await UnblockProcessAsync();
        }
        else
        {
            await BlockProcessAsync();
        }
    }

    [RelayCommand]
    private void OpenFileLocation()
    {
        if (SelectedProcess == null || string.IsNullOrEmpty(SelectedProcess.ProcessPath)) return;

        try
        {
            Process.Start("explorer.exe", $"/select,\"{SelectedProcess.ProcessPath}\"");
        }
        catch (Exception ex)
        {
            StatusMessage = $"Failed to open file location: {ex.Message}";
        }
    }

    [RelayCommand]
    private void ToggleBlocking()
    {
        if (IsBlockingEnabled)
        {
            _hookBlockerService.StopBlocking();
            IsBlockingEnabled = false;
            StatusMessage = "Hook blocker service stopped. Blocked processes will no longer be terminated automatically.";
        }
        else
        {
            _hookBlockerService.StartBlocking();
            IsBlockingEnabled = true;
            StatusMessage = "Hook blocker service started. Blocked processes will be terminated automatically.";
        }
    }
}
