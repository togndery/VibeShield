using System;
using System.Collections.Generic;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Navigation;
using System.Windows.Shapes;

namespace VibeShield.App.Controls
{
    /// <summary>
    /// Interaction logic for KpiCard.xaml
    /// </summary>
    public partial class KpiCard : UserControl
    {
        public KpiCard()
        {
            InitializeComponent();
        }

        public static readonly DependencyProperty LabelProperty =
            DependencyProperty.Register(nameof(Label), typeof(string), typeof(KpiCard), new PropertyMetadata(string.Empty));              


        
       
        public string Label
        {
            get => (string)GetValue(LabelProperty);
            set => SetValue(LabelProperty, value);
        }



        public string Value
        {
            get { return (string)GetValue(ValueProperty); }
            set { SetValue(ValueProperty, value); }
        }

        // Using a DependencyProperty as the backing store for Value.  This enables animation, styling, binding, etc...
        public static readonly DependencyProperty ValueProperty =
            DependencyProperty.Register(nameof(Value), typeof(string), typeof(KpiCard), new PropertyMetadata(string.Empty));





        public string Trend
        {
            get { return (string)GetValue(TrendProperty); }
            set { SetValue(TrendProperty, value); }
        }

        // Using a DependencyProperty as the backing store for Trend.  This enables animation, styling, binding, etc...
        public static readonly DependencyProperty TrendProperty =
            DependencyProperty.Register(nameof(Trend), typeof(string), typeof(KpiCard), new PropertyMetadata(string.Empty));




        public string Icon
        {
            get { return (string)GetValue(IconProperty); }
            set { SetValue(IconProperty, value); }
        }

        // Using a DependencyProperty as the backing store for Icon.  This enables animation, styling, binding, etc...
        public static readonly DependencyProperty IconProperty =
            DependencyProperty.Register(nameof(Icon), typeof(string), typeof(KpiCard), new PropertyMetadata(string.Empty));




        public Brush AccentBrush
        {
            get => (Brush)GetValue(AccentBrushProperty);
            set => SetValue(AccentBrushProperty, value);
        }

        // Using a DependencyProperty as the backing store for MyProperty.  This enables animation, styling, binding, etc...
        public static readonly DependencyProperty AccentBrushProperty =
         DependencyProperty.Register(nameof(AccentBrush), typeof(Brush), typeof(KpiCard),
             new PropertyMetadata(Brushes.DeepSkyBlue));





        // Optional: makes the card clickable (used on the Results page to filter findings).
        public System.Windows.Input.ICommand? Command
        {
            get => (System.Windows.Input.ICommand?)GetValue(CommandProperty);
            set => SetValue(CommandProperty, value);
        }

        public static readonly DependencyProperty CommandProperty =
            DependencyProperty.Register(nameof(Command), typeof(System.Windows.Input.ICommand), typeof(KpiCard),
                new PropertyMetadata(null));

        public object? CommandParameter
        {
            get => GetValue(CommandParameterProperty);
            set => SetValue(CommandParameterProperty, value);
        }

        public static readonly DependencyProperty CommandParameterProperty =
            DependencyProperty.Register(nameof(CommandParameter), typeof(object), typeof(KpiCard),
                new PropertyMetadata(null));

    }
}
