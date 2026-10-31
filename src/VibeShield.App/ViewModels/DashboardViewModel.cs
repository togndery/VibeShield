using System;
using System.Collections.Generic;
using System.Text;

namespace VibeShield.App.ViewModels
{
    public class DashboardViewModel :PageViewModel
    {
        public override string Title => "Dashboard";

        public override string Subtitle => "Security overview · last 30 days";
    }
}
