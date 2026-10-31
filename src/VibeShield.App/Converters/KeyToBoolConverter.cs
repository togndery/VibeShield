using System.Globalization;
using System.Windows.Data;

namespace VibeShield.App.Converters;

// Keeps a sidebar RadioButton in sync with the current page key, in both directions.
public class KeyToBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        Equals(value, parameter);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? parameter : Binding.DoNothing;
}
