using System.Globalization;
using System.Windows;
using System.Windows.Data;
using VibeShield.Core.Models;

namespace VibeShield.App.Converters;

// Severity -> the matching brush from Themes/Colors.xaml.
public class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var key = value switch
        {
            Severity.Critical => "CriticalBrush",
            Severity.High => "HighBrush",
            Severity.Medium => "MediumBrush",
            Severity.Low => "LowBrush",
            _ => "TextMutedBrush"
        };
        return Application.Current.FindResource(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
