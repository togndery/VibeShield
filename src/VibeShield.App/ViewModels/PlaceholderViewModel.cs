using System;
using System.Collections.Generic;
using System.Text;

namespace VibeShield.App.ViewModels
{

    public class PlaceholderViewModel(string title , string subtitle) :PageViewModel
    {

       public override string Title => title; 
       
       public override string Subtitle => subtitle;
       
    }
}
