using System;
using System.Collections.Generic;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
namespace VibeShield.App.ViewModels
{
    public abstract class PageViewModel : ObservableObject
    {
        public abstract string Title { get; }

        public abstract string Subtitle { get; }
    }
}
