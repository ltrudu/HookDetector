using System.Net;
using System.Runtime.InteropServices;
using HookDetector.Models;

namespace HookDetector.Services;

public class NetworkService
{
    public List<NetworkConnection> GetConnectionsForProcess(int processId)
    {
        var connections = new List<NetworkConnection>();

        // Get TCP connections
        connections.AddRange(GetTcpConnections(processId));

        // Get UDP connections
        connections.AddRange(GetUdpConnections(processId));

        return connections;
    }

    public List<NetworkConnection> GetAllConnections()
    {
        var connections = new List<NetworkConnection>();
        connections.AddRange(GetAllTcpConnections());
        connections.AddRange(GetAllUdpConnections());
        return connections;
    }

    private List<NetworkConnection> GetTcpConnections(int processId)
    {
        var connections = new List<NetworkConnection>();

        try
        {
            int bufferSize = 0;
            NativeInterop.GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true,
                NativeInterop.AF_INET, NativeInterop.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL);

            IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint result = NativeInterop.GetExtendedTcpTable(tcpTablePtr, ref bufferSize, true,
                    NativeInterop.AF_INET, NativeInterop.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL);

                if (result == 0)
                {
                    int numEntries = Marshal.ReadInt32(tcpTablePtr);
                    IntPtr rowPtr = tcpTablePtr + 4;
                    int rowSize = Marshal.SizeOf<NativeInterop.MIB_TCPROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<NativeInterop.MIB_TCPROW_OWNER_PID>(rowPtr);
                        if (row.owningPid == processId)
                        {
                            connections.Add(new NetworkConnection
                            {
                                ProcessId = row.owningPid,
                                LocalAddress = NativeInterop.ConvertIpAddress(row.localAddr),
                                LocalPort = row.LocalPort,
                                RemoteAddress = NativeInterop.ConvertIpAddress(row.remoteAddr),
                                RemotePort = row.RemotePort,
                                State = NativeInterop.GetTcpState(row.state),
                                Protocol = "TCP"
                            });
                        }
                        rowPtr += rowSize;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(tcpTablePtr);
            }
        }
        catch { }

        return connections;
    }

    private List<NetworkConnection> GetAllTcpConnections()
    {
        var connections = new List<NetworkConnection>();

        try
        {
            int bufferSize = 0;
            NativeInterop.GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true,
                NativeInterop.AF_INET, NativeInterop.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL);

            IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint result = NativeInterop.GetExtendedTcpTable(tcpTablePtr, ref bufferSize, true,
                    NativeInterop.AF_INET, NativeInterop.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL);

                if (result == 0)
                {
                    int numEntries = Marshal.ReadInt32(tcpTablePtr);
                    IntPtr rowPtr = tcpTablePtr + 4;
                    int rowSize = Marshal.SizeOf<NativeInterop.MIB_TCPROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<NativeInterop.MIB_TCPROW_OWNER_PID>(rowPtr);
                        connections.Add(new NetworkConnection
                        {
                            ProcessId = row.owningPid,
                            LocalAddress = NativeInterop.ConvertIpAddress(row.localAddr),
                            LocalPort = row.LocalPort,
                            RemoteAddress = NativeInterop.ConvertIpAddress(row.remoteAddr),
                            RemotePort = row.RemotePort,
                            State = NativeInterop.GetTcpState(row.state),
                            Protocol = "TCP"
                        });
                        rowPtr += rowSize;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(tcpTablePtr);
            }
        }
        catch { }

        return connections;
    }

    private List<NetworkConnection> GetUdpConnections(int processId)
    {
        var connections = new List<NetworkConnection>();

        try
        {
            int bufferSize = 0;
            NativeInterop.GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, true,
                NativeInterop.AF_INET, NativeInterop.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID);

            IntPtr udpTablePtr = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint result = NativeInterop.GetExtendedUdpTable(udpTablePtr, ref bufferSize, true,
                    NativeInterop.AF_INET, NativeInterop.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID);

                if (result == 0)
                {
                    int numEntries = Marshal.ReadInt32(udpTablePtr);
                    IntPtr rowPtr = udpTablePtr + 4;
                    int rowSize = Marshal.SizeOf<NativeInterop.MIB_UDPROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<NativeInterop.MIB_UDPROW_OWNER_PID>(rowPtr);
                        if (row.owningPid == processId)
                        {
                            connections.Add(new NetworkConnection
                            {
                                ProcessId = row.owningPid,
                                LocalAddress = NativeInterop.ConvertIpAddress(row.localAddr),
                                LocalPort = row.LocalPort,
                                RemoteAddress = "*",
                                RemotePort = 0,
                                State = "Listening",
                                Protocol = "UDP"
                            });
                        }
                        rowPtr += rowSize;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(udpTablePtr);
            }
        }
        catch { }

        return connections;
    }

    private List<NetworkConnection> GetAllUdpConnections()
    {
        var connections = new List<NetworkConnection>();

        try
        {
            int bufferSize = 0;
            NativeInterop.GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, true,
                NativeInterop.AF_INET, NativeInterop.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID);

            IntPtr udpTablePtr = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint result = NativeInterop.GetExtendedUdpTable(udpTablePtr, ref bufferSize, true,
                    NativeInterop.AF_INET, NativeInterop.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID);

                if (result == 0)
                {
                    int numEntries = Marshal.ReadInt32(udpTablePtr);
                    IntPtr rowPtr = udpTablePtr + 4;
                    int rowSize = Marshal.SizeOf<NativeInterop.MIB_UDPROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<NativeInterop.MIB_UDPROW_OWNER_PID>(rowPtr);
                        connections.Add(new NetworkConnection
                        {
                            ProcessId = row.owningPid,
                            LocalAddress = NativeInterop.ConvertIpAddress(row.localAddr),
                            LocalPort = row.LocalPort,
                            RemoteAddress = "*",
                            RemotePort = 0,
                            State = "Listening",
                            Protocol = "UDP"
                        });
                        rowPtr += rowSize;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(udpTablePtr);
            }
        }
        catch { }

        return connections;
    }
}
