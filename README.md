# Hook Detector

A modern Windows application that detects and displays system hooks (keyboard, mouse) installed by running applications, along with their network connections and file handles.

## Features

- **Hook Detection**: Identifies applications that have installed keyboard and mouse hooks
- **Process Information**: Shows detailed info about processes with hooks (path, memory usage, PID)
- **Network Monitoring**: Lists all network connections for each hooking process
- **External Connection Alerts**: Highlights processes with external (non-localhost) connections
- **File Handles**: Displays open file handles for selected processes
- **Modern UI**: Material Design interface with dark theme
- **Export**: Generate detailed reports in text format

## Requirements

- Windows 10/11
- Administrator privileges (recommended for full detection capabilities)

## Building

```bash
cd HookDetector
dotnet build --configuration Release
```

## Publishing (Self-contained executable)

```bash
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish
```

## Usage

1. Run `HookDetector.exe` as Administrator
2. Click "Scan" to detect hooks (auto-scans on startup)
3. Select a process from the list to view details
4. Use tabs to view Hooks, Network Connections, or File Handles
5. Click "Export" to save a detailed report

## Hook Types Detected

| Type | Description |
|------|-------------|
| LowLevelKeyboard | Global keyboard input monitoring (WH_KEYBOARD_LL) |
| LowLevelMouse | Global mouse input monitoring (WH_MOUSE_LL) |
| Keyboard | Thread-specific keyboard hook (WH_KEYBOARD) |
| Mouse | Thread-specific mouse hook (WH_MOUSE) |
| CallWndProc | Window message interception |
| GetMessage | Message queue monitoring |
| Shell | Shell event notifications |
| CBT | Computer-based training events |
| Debug | Debug information hooks |

## Known Applications Detected

The detector identifies common applications known to install hooks:

- **Gaming Peripherals**: Razer Synapse, Logitech G Hub, Corsair iCUE, SteelSeries Engine
- **Automation**: AutoHotKey, AutoIt
- **Streaming**: OBS, Streamlabs, XSplit
- **Screenshots**: ShareX, Greenshot, Lightshot, Snagit
- **Remote Desktop**: TeamViewer, AnyDesk, Parsec
- **Input Sharing**: Synergy, Barrier, Mouse Without Borders
- **Productivity**: PowerToys, Everything, Ditto
- **Gaming Overlays**: Discord, Steam, NVIDIA GeForce

## Security Notice

This tool is designed for legitimate security analysis and system monitoring. It requires administrator privileges to access system information about other processes.

## License

MIT License
