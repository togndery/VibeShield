using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace VibeShield.App;

public partial class SplashWindow : Window
{
    private const string Glyphs = "アイウエオカキクケコサシスセソタチツテトナニヌ0123456789ABCDEF<>/{}=$#*";
    private static readonly Brush GreenBrush = new SolidColorBrush(Color.FromRgb(0x00, 0xFF, 0x88));
    private static readonly Brush DimBrush = new SolidColorBrush(Color.FromRgb(0x5F, 0x8F, 0x73));

    private readonly Random _rng = new();
    private readonly List<RainColumn> _columns = new();
    private readonly DispatcherTimer _rainTimer = new() { Interval = TimeSpan.FromMilliseconds(70) };
    private readonly DispatcherTimer _bootTimer = new() { Interval = TimeSpan.FromMilliseconds(300) };

    private int _bootStep;
    private bool _finished;

    private static readonly (string Body, string Tag)[] BootLines =
    [
        ("> boot sentinel core", "[OK]"),
        ("> load scan modules (10)", "[OK]"),
        ("> secret signatures: 12 patterns", "[OK]"),
        ("> osv.dev vulnerability feed", "[READY]"),
        ("> db probes: supabase · firebase", "[READY]"),
        ("> engine mode: read-only", "[LOCKED]"),
    ];

    /// <summary>Raised after the intro finishes and the window has faded out.</summary>
    public event Action? Completed;

    public SplashWindow()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        BuildRain();
        _rainTimer.Tick += (_, _) => StepRain();
        _rainTimer.Start();

        _bootTimer.Tick += (_, _) => StepBoot();
        _bootTimer.Start();
    }

    // ---------- matrix rain ----------

    private sealed class RainColumn
    {
        public required TextBlock Block;
        public double Y;
        public double Speed;
        public int Length;
    }

    private void BuildRain()
    {
        double width = Rain.ActualWidth > 0 ? Rain.ActualWidth : Width;
        const double cell = 16;
        int cols = Math.Max(1, (int)(width / cell));

        for (int i = 0; i < cols; i++)
        {
            var fade = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(0, 1),
                GradientStops =
                {
                    new GradientStop(Color.FromArgb(0x00, 0x00, 0xFF, 0x88), 0.0),
                    new GradientStop(Color.FromArgb(0x55, 0x00, 0xFF, 0x88), 0.7),
                    new GradientStop(Color.FromArgb(0xFF, 0xC8, 0xFF, 0xE0), 1.0),
                }
            };

            var tb = new TextBlock
            {
                FontFamily = new FontFamily("Consolas, Cascadia Mono, monospace"),
                FontSize = 15,
                LineHeight = 17,
                LineStackingStrategy = LineStackingStrategy.BlockLineHeight,
                Foreground = fade,
                Text = RandomTrail(out int len)
            };

            Canvas.SetLeft(tb, i * cell);
            Rain.Children.Add(tb);

            _columns.Add(new RainColumn
            {
                Block = tb,
                Length = len,
                Y = _rng.Next(-600, 0),
                Speed = 6 + _rng.NextDouble() * 10
            });

            Canvas.SetTop(tb, _columns[^1].Y);
        }
    }

    private string RandomTrail(out int length)
    {
        length = 6 + _rng.Next(14);
        var chars = new char[length];
        for (int i = 0; i < length; i++)
            chars[i] = Glyphs[_rng.Next(Glyphs.Length)];
        return string.Join('\n', chars);
    }

    private void StepRain()
    {
        double height = Rain.ActualHeight > 0 ? Rain.ActualHeight : Height;

        foreach (var col in _columns)
        {
            col.Y += col.Speed;
            if (col.Y > height)
            {
                col.Y = -_rng.Next(80, 500);
                col.Speed = 6 + _rng.NextDouble() * 10;
                col.Block.Text = RandomTrail(out int len);
                col.Length = len;
            }
            else if (_rng.NextDouble() < 0.5)
            {
                // flicker a single glyph so the stream keeps churning
                col.Block.Text = RandomTrail(out int len);
                col.Length = len;
            }

            Canvas.SetTop(col.Block, col.Y);
        }
    }

    // ---------- boot sequence + progress ----------

    private void StepBoot()
    {
        if (_bootStep >= BootLines.Length)
        {
            _bootTimer.Stop();
            Finish();
            return;
        }

        var (body, tag) = BootLines[_bootStep];

        var line = new TextBlock
        {
            FontFamily = new FontFamily("Consolas, Cascadia Mono, monospace"),
            FontSize = 12,
            Margin = new Thickness(0, 0, 0, 3),
            Opacity = 0
        };
        line.Inlines.Add(new Run(body + "  ") { Foreground = DimBrush });
        line.Inlines.Add(new Run(tag) { Foreground = GreenBrush, FontWeight = FontWeights.Bold });
        Log.Children.Add(line);

        line.BeginAnimation(OpacityProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(140)));

        _bootStep++;
        double pct = (double)_bootStep / BootLines.Length;

        StatusLine.Text = _bootStep < BootLines.Length ? body.TrimStart('>', ' ') : "ready";
        Pct.Text = $"{(int)Math.Round(pct * 100)}%";

        double target = 460 * pct;
        Bar.BeginAnimation(WidthProperty,
            new DoubleAnimation(Bar.Width, target, TimeSpan.FromMilliseconds(260))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            });
    }

    private void Finish()
    {
        if (_finished)
            return;
        _finished = true;

        // brief hold, then fade the whole window out and signal the app.
        var hold = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(480) };
        hold.Tick += (_, _) =>
        {
            hold.Stop();

            var fade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(380));
            fade.Completed += (_, _) =>
            {
                _rainTimer.Stop();
                Completed?.Invoke();
            };
            BeginAnimation(OpacityProperty, fade);
        };
        hold.Start();
    }
}
