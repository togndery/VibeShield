using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace VibeShield.App.Converters;

// Visible when the bound value equals the ConverterParameter; used to switch between tab panels.
public class KeyToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        Equals(value?.ToString(), parameter?.ToString()) ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
