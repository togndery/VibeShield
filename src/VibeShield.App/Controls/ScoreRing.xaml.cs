using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace VibeShield.App.Controls;

public partial class ScoreRing : UserControl
{
    private const double Thickness = 10;

    public ScoreRing()
    {
        InitializeComponent();
        UpdateArc();
    }

    public static readonly DependencyProperty ValueProperty =
        DependencyProperty.Register(nameof(Value), typeof(int), typeof(ScoreRing),
            new PropertyMetadata(0, (d, _) => ((ScoreRing)d).UpdateArc()));

    public int Value
    {
        get => (int)GetValue(ValueProperty);
        set => SetValue(ValueProperty, value);
    }

    public static readonly DependencyProperty RingBrushProperty =
        DependencyProperty.Register(nameof(RingBrush), typeof(Brush), typeof(ScoreRing),
            new PropertyMetadata(Brushes.DeepSkyBlue));

    public Brush RingBrush
    {
        get => (Brush)GetValue(RingBrushProperty);
        set => SetValue(RingBrushProperty, value);
    }

    // Draw part of the circle with a dash: dash length = circumference * score / 100.
    // WPF measures dashes in units of StrokeThickness, so divide by it.
    private void UpdateArc()
    {
        var radius = (Width - Thickness) / 2;
        var circumference = 2 * Math.PI * radius;
        var visible = circumference * Math.Clamp(Value, 0, 100) / 100;
        Arc.StrokeDashArray = new DoubleCollection { visible / Thickness, 1000 };
    }
}
