using System.Threading.Tasks;
using System.Windows;

namespace HookDetector.Views;

/// <summary>
/// A warning dialog that displays a message with options to proceed or cancel,
/// and a checkbox to suppress future warnings of the same type.
/// </summary>
public partial class WarningDialog : Window
{
    /// <summary>
    /// Gets or sets the warning title displayed in the header.
    /// </summary>
    public new string Title
    {
        get => TitleText.Text;
        set => TitleText.Text = value;
    }

    /// <summary>
    /// Gets or sets the detailed warning message.
    /// </summary>
    public string Message
    {
        get => MessageText.Text;
        set => MessageText.Text = value;
    }

    /// <summary>
    /// Gets or sets the warning type identifier used for tracking suppressed warnings.
    /// </summary>
    public string WarningType { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets whether the "Do not show this warning again" checkbox is checked.
    /// </summary>
    public bool DontShowAgain
    {
        get => DontShowAgainCheckBox.IsChecked ?? false;
        set => DontShowAgainCheckBox.IsChecked = value;
    }

    /// <summary>
    /// Initializes a new instance of the WarningDialog.
    /// </summary>
    public WarningDialog()
    {
        InitializeComponent();
    }

    /// <summary>
    /// Shows a warning dialog and returns whether the user chose to proceed
    /// and whether they want to suppress future warnings.
    /// </summary>
    /// <param name="owner">The owner window for modal positioning.</param>
    /// <param name="title">The warning title displayed in the header.</param>
    /// <param name="message">The detailed warning message.</param>
    /// <param name="warningType">An identifier for this type of warning (used for tracking suppression).</param>
    /// <returns>
    /// A task containing a tuple with:
    /// - Proceed: true if the user clicked Proceed, false if they clicked Cancel or closed the dialog.
    /// - DontShowAgain: true if the user checked "Do not show this warning again".
    /// </returns>
    public static Task<(bool Proceed, bool DontShowAgain)> Show(Window? owner, string title, string message, string warningType)
    {
        return Task.Run(() =>
        {
            return Application.Current.Dispatcher.Invoke(() =>
            {
                var dialog = new WarningDialog
                {
                    Title = title,
                    Message = message,
                    WarningType = warningType
                };

                if (owner != null)
                {
                    dialog.Owner = owner;
                }
                else
                {
                    dialog.WindowStartupLocation = WindowStartupLocation.CenterScreen;
                }

                var result = dialog.ShowDialog();

                return (result == true, dialog.DontShowAgain);
            });
        });
    }

    private void ProceedButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
