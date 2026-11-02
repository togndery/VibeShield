using CommunityToolkit.Mvvm.ComponentModel;
using VibeShield.Core.Models;

namespace VibeShield.App.ViewModels;

// Wraps a Finding so the UI can track whether the user ignored it, without changing the record.
public partial class FindingRow(Finding finding) : ObservableObject
{
    public Finding Finding { get; } = finding;

    [ObservableProperty]
    public partial bool IsIgnored { get; set; }
}
