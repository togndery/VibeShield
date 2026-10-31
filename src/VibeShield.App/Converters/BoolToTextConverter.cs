using System.Globalization;
using System.Windows.Data;

namespace VibeShield.App.Converters;

// true -> TrueText, false -> FalseText (for example "on" / "off").
public class BoolToTextConverter : IValueConverter
{
    public string TrueText { get; set; } = "on";
    public string FalseText { get; set; } = "off";

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? TrueText : FalseText;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
