using System;
using System.Collections.Generic;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
namespace VibeShield.App.ViewModels
{
    public partial class MainViewModel : ObservableObject
    {
        private readonly Dictionary<string, PageViewModel> _pages = new Dictionary<string, PageViewModel>
        {

       
              ["dashbord"] = new DashboardViewModel(),
              ["scanner"] = new PlaceholderViewModel("Website Scanner", "Scan a site or project you own"),
              ["vulns"] = new PlaceholderViewModel("Vulnerability Center", "All open findings"),
              ["tech"] = new PlaceholderViewModel("Technology Intel", "Frameworks and services detected"),
              ["performance"] = new PlaceholderViewModel("Performance", "Load time and Core Web Vitals"),
             ["seo"] = new PlaceholderViewModel("SEO Intelligence", "Search visibility checks"),
             ["history"] = new PlaceholderViewModel("History & Reports", "Past scans and PDF reports"),
             ["settings"] = new PlaceholderViewModel("Settings", "Language, privacy and scan options"),
        };

        [ObservableProperty]
        public partial PageViewModel CurrentPage { get; set; }

        public MainViewModel()
        {
            CurrentPage = _pages["dashbord"];
        }

        [RelayCommand]
        private void Navigate(string key)
        {
            if(_pages.TryGetValue(key, out var page))
                CurrentPage = page;
        }
    }
}
