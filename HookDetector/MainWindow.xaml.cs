using System.Windows;
using HookDetector.ViewModels;

namespace HookDetector;

/// <summary>
/// Interaction logic for MainWindow.xaml
/// </summary>
public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Loaded += MainWindow_Loaded;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        // Auto-scan on startup
        if (DataContext is MainViewModel vm)
        {
            await Task.Delay(500); // Small delay for UI to render
            vm.ScanCommand.Execute(null);
        }
    }
}