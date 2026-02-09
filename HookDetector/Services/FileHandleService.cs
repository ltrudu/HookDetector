using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using HookDetector.Models;

namespace HookDetector.Services;

public class FileHandleService
{
    [DllImport("ntdll.dll")]
    private static extern uint NtQuerySystemInformation(int SystemInformationClass, IntPtr SystemInformation, int SystemInformationLength, out int ReturnLength);

    [DllImport("ntdll.dll")]
    private static extern uint NtQueryObject(IntPtr Handle, int ObjectInformationClass, IntPtr ObjectInformation, int ObjectInformationLength, out int ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint processAccess, bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr hSourceProcessHandle, IntPtr hSourceHandle, IntPtr hTargetProcessHandle, out IntPtr lpTargetHandle, uint dwDesiredAccess, bool bInheritHandle, uint dwOptions);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private const int SystemHandleInformation = 16;
    private const int ObjectNameInformation = 1;
    private const int ObjectTypeInformation = 2;
    private const uint PROCESS_DUP_HANDLE = 0x0040;
    private const uint DUPLICATE_SAME_ACCESS = 0x0002;
    private const uint STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_HANDLE_INFORMATION
    {
        public int HandleCount;
        public SYSTEM_HANDLE_ENTRY Handles;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_HANDLE_ENTRY
    {
        public int OwnerPid;
        public byte ObjectType;
        public byte Flags;
        public short Handle;
        public IntPtr Object;
        public int GrantedAccess;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct OBJECT_NAME_INFORMATION
    {
        public UNICODE_STRING Name;
    }

    public List<FileHandleInfo> GetFileHandlesForProcess(int processId)
    {
        var handles = new List<FileHandleInfo>();

        try
        {
            // Use a simpler approach - enumerate via Process.GetProcessById
            var process = Process.GetProcessById(processId);

            // Get handles via native API
            int length = 0x10000;
            IntPtr ptr = Marshal.AllocHGlobal(length);

            try
            {
                uint status;
                while ((status = NtQuerySystemInformation(SystemHandleInformation, ptr, length, out int returnLength)) == STATUS_INFO_LENGTH_MISMATCH)
                {
                    length = returnLength + 0x10000;
                    Marshal.FreeHGlobal(ptr);
                    ptr = Marshal.AllocHGlobal(length);
                }

                if (status == 0)
                {
                    int handleCount = Marshal.ReadInt32(ptr);
                    IntPtr handlePtr = ptr + IntPtr.Size;
                    int handleSize = Marshal.SizeOf<SYSTEM_HANDLE_ENTRY>();

                    // Limit the number of handles we process to avoid hanging
                    int maxHandles = Math.Min(handleCount, 10000);
                    int processedForPid = 0;
                    int maxHandlesPerProcess = 100;

                    for (int i = 0; i < maxHandles && processedForPid < maxHandlesPerProcess; i++)
                    {
                        var handleEntry = Marshal.PtrToStructure<SYSTEM_HANDLE_ENTRY>(handlePtr);

                        if (handleEntry.OwnerPid == processId)
                        {
                            var fileHandle = TryGetFileHandleInfo(handleEntry, processId);
                            if (fileHandle != null && !string.IsNullOrEmpty(fileHandle.FilePath))
                            {
                                handles.Add(fileHandle);
                                processedForPid++;
                            }
                        }

                        handlePtr += handleSize;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch (Exception)
        {
            // Process may have exited or access denied
        }

        return handles;
    }

    private FileHandleInfo? TryGetFileHandleInfo(SYSTEM_HANDLE_ENTRY entry, int processId)
    {
        IntPtr processHandle = IntPtr.Zero;
        IntPtr dupHandle = IntPtr.Zero;

        try
        {
            processHandle = OpenProcess(PROCESS_DUP_HANDLE, false, processId);
            if (processHandle == IntPtr.Zero)
                return null;

            // Try to duplicate the handle
            if (!DuplicateHandle(processHandle, (IntPtr)entry.Handle, GetCurrentProcess(), out dupHandle, 0, false, DUPLICATE_SAME_ACCESS))
                return null;

            // Query the object type first
            string typeName = GetObjectTypeName(dupHandle);
            if (string.IsNullOrEmpty(typeName))
                return null;

            // Only process file handles
            if (typeName != "File")
                return null;

            // Get the object name (file path)
            string? filePath = GetObjectName(dupHandle);
            if (string.IsNullOrEmpty(filePath))
                return null;

            // Convert device path to DOS path
            filePath = ConvertDevicePathToDosPath(filePath);

            return new FileHandleInfo
            {
                ProcessId = processId,
                HandleType = typeName,
                FilePath = filePath ?? string.Empty
            };
        }
        catch
        {
            return null;
        }
        finally
        {
            if (dupHandle != IntPtr.Zero)
                CloseHandle(dupHandle);
            if (processHandle != IntPtr.Zero)
                CloseHandle(processHandle);
        }
    }

    private string GetObjectTypeName(IntPtr handle)
    {
        int length = 0x1000;
        IntPtr ptr = Marshal.AllocHGlobal(length);

        try
        {
            if (NtQueryObject(handle, ObjectTypeInformation, ptr, length, out _) == 0)
            {
                var typeInfo = Marshal.PtrToStructure<UNICODE_STRING>(ptr);
                if (typeInfo.Buffer != IntPtr.Zero && typeInfo.Length > 0)
                {
                    return Marshal.PtrToStringUni(typeInfo.Buffer, typeInfo.Length / 2) ?? string.Empty;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return string.Empty;
    }

    private string? GetObjectName(IntPtr handle)
    {
        int length = 0x1000;
        IntPtr ptr = Marshal.AllocHGlobal(length);

        try
        {
            // Use a timeout to avoid hanging on pipe handles
            var task = Task.Run(() =>
            {
                return NtQueryObject(handle, ObjectNameInformation, ptr, length, out _);
            });

            if (!task.Wait(100)) // 100ms timeout
                return null;

            if (task.Result == 0)
            {
                var nameInfo = Marshal.PtrToStructure<OBJECT_NAME_INFORMATION>(ptr);
                if (nameInfo.Name.Buffer != IntPtr.Zero && nameInfo.Name.Length > 0)
                {
                    return Marshal.PtrToStringUni(nameInfo.Name.Buffer, nameInfo.Name.Length / 2);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return null;
    }

    private string? ConvertDevicePathToDosPath(string devicePath)
    {
        if (string.IsNullOrEmpty(devicePath))
            return devicePath;

        // Common device path prefixes
        var drives = DriveInfo.GetDrives();
        foreach (var drive in drives)
        {
            try
            {
                var driveLetter = drive.Name.TrimEnd('\\');
                var deviceName = new StringBuilder(256);
                if (QueryDosDevice(driveLetter, deviceName, 256) > 0)
                {
                    var device = deviceName.ToString();
                    if (devicePath.StartsWith(device, StringComparison.OrdinalIgnoreCase))
                    {
                        return driveLetter + devicePath.Substring(device.Length);
                    }
                }
            }
            catch { }
        }

        // Handle common prefixes
        if (devicePath.StartsWith(@"\Device\HarddiskVolume"))
        {
            // Try to extract and map
            return devicePath;
        }

        if (devicePath.StartsWith(@"\Device\Mup\"))
        {
            // Network path
            return @"\\" + devicePath.Substring(12);
        }

        return devicePath;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
}
