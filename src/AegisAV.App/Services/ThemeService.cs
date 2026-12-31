using AegisAV.Contracts.Models;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;

namespace AegisAV.App.Services;

public sealed class ThemeService
{
    private readonly FrameworkElement _root;
    private readonly AppWindowTitleBar? _titleBar;

    public ThemeService(FrameworkElement root, AppWindowTitleBar? titleBar = null)
    {
        _root = root;
        _titleBar = titleBar;
    }

    public AppTheme Current { get; private set; } = AppTheme.System;

    public void Apply(AppTheme theme)
    {
        Current = theme;
        _root.RequestedTheme = theme switch
        {
            AppTheme.Light => ElementTheme.Light,
            AppTheme.Dark => ElementTheme.Dark,
            _ => ElementTheme.Default,
        };

        if (_titleBar is not null)
        {
            _titleBar.PreferredTheme = theme switch
            {
                AppTheme.Light => TitleBarTheme.Light,
                AppTheme.Dark => TitleBarTheme.Dark,
                _ => TitleBarTheme.UseDefaultAppMode,
            };
        }
    }
}
