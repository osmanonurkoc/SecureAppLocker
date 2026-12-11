using System;
using System.Collections.Generic;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using SecureAppLocker.Core;

namespace SecureAppLocker.Manager
{
    public static class Loc
    {
        private static readonly List<WeakReference<UIElement>> _roots = new();
        private static readonly object _rootLock = new();
        private static bool _subscribed;

        public static readonly DependencyProperty KeyProperty =
            DependencyProperty.RegisterAttached("Key", typeof(string), typeof(Loc), new PropertyMetadata(null, OnLocPropertyChanged));

        public static readonly DependencyProperty HeaderProperty =
            DependencyProperty.RegisterAttached("Header", typeof(string), typeof(Loc), new PropertyMetadata(null, OnLocPropertyChanged));

        public static readonly DependencyProperty PlaceholderProperty =
            DependencyProperty.RegisterAttached("Placeholder", typeof(string), typeof(Loc), new PropertyMetadata(null, OnLocPropertyChanged));

        public static readonly DependencyProperty TooltipProperty =
            DependencyProperty.RegisterAttached("Tooltip", typeof(string), typeof(Loc), new PropertyMetadata(null, OnLocPropertyChanged));

        public static readonly DependencyProperty OnContentProperty =
            DependencyProperty.RegisterAttached("OnContent", typeof(string), typeof(Loc), new PropertyMetadata(null, OnLocPropertyChanged));

        public static readonly DependencyProperty OffContentProperty =
            DependencyProperty.RegisterAttached("OffContent", typeof(string), typeof(Loc), new PropertyMetadata(null, OnLocPropertyChanged));

        private static readonly DependencyProperty OriginalTextProperty =
            DependencyProperty.RegisterAttached("OriginalText", typeof(string), typeof(Loc), new PropertyMetadata(null));

        private static readonly DependencyProperty OriginalHeaderProperty =
            DependencyProperty.RegisterAttached("OriginalHeader", typeof(string), typeof(Loc), new PropertyMetadata(null));

        private static readonly DependencyProperty OriginalPlaceholderProperty =
            DependencyProperty.RegisterAttached("OriginalPlaceholder", typeof(string), typeof(Loc), new PropertyMetadata(null));

        private static readonly DependencyProperty OriginalTooltipProperty =
            DependencyProperty.RegisterAttached("OriginalTooltip", typeof(string), typeof(Loc), new PropertyMetadata(null));

        private static readonly DependencyProperty OriginalOnContentProperty =
            DependencyProperty.RegisterAttached("OriginalOnContent", typeof(string), typeof(Loc), new PropertyMetadata(null));

        private static readonly DependencyProperty OriginalOffContentProperty =
            DependencyProperty.RegisterAttached("OriginalOffContent", typeof(string), typeof(Loc), new PropertyMetadata(null));

        public static string? GetKey(DependencyObject obj) => (string?)obj.GetValue(KeyProperty);
        public static void SetKey(DependencyObject obj, string? value) => obj.SetValue(KeyProperty, value);

        public static string? GetHeader(DependencyObject obj) => (string?)obj.GetValue(HeaderProperty);
        public static void SetHeader(DependencyObject obj, string? value) => obj.SetValue(HeaderProperty, value);

        public static string? GetPlaceholder(DependencyObject obj) => (string?)obj.GetValue(PlaceholderProperty);
        public static void SetPlaceholder(DependencyObject obj, string? value) => obj.SetValue(PlaceholderProperty, value);

        public static string? GetTooltip(DependencyObject obj) => (string?)obj.GetValue(TooltipProperty);
        public static void SetTooltip(DependencyObject obj, string? value) => obj.SetValue(TooltipProperty, value);

        public static string? GetOnContent(DependencyObject obj) => (string?)obj.GetValue(OnContentProperty);
        public static void SetOnContent(DependencyObject obj, string? value) => obj.SetValue(OnContentProperty, value);

        public static string? GetOffContent(DependencyObject obj) => (string?)obj.GetValue(OffContentProperty);
        public static void SetOffContent(DependencyObject obj, string? value) => obj.SetValue(OffContentProperty, value);

        public static void RegisterRoot(UIElement? root)
        {
            if (root == null) return;

            EnsureSubscribed();

            lock (_rootLock)
            {
                bool alreadyRegistered = false;
                for (int i = _roots.Count - 1; i >= 0; i--)
                {
                    if (_roots[i].TryGetTarget(out var existing))
                    {
                        if (ReferenceEquals(existing, root))
                            alreadyRegistered = true;
                    }
                    else
                    {
                        _roots.RemoveAt(i);
                    }
                }

                if (!alreadyRegistered)
                {
                    _roots.Add(new WeakReference<UIElement>(root));
                }
            }

            WalkTree(root, ApplyToElement);
        }

        private static void OnLocPropertyChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
        {
            EnsureSubscribed();

            if (d is FrameworkElement fe)
            {
                fe.Loaded -= Element_Loaded;
                fe.Loaded += Element_Loaded;

                if (fe.IsLoaded)
                {
                    ApplyToElement(d);
                }
            }
        }

        private static void Element_Loaded(object sender, RoutedEventArgs e)
        {
            if (sender is DependencyObject d)
            {
                ApplyToElement(d);
            }
        }

        private static void EnsureSubscribed()
        {
            if (_subscribed) return;
            _subscribed = true;
            LocalizationManager.LanguageChanged += (_, _) => RefreshAll();
        }

        public static void RefreshAll()
        {
            List<UIElement> aliveRoots = new();
            lock (_rootLock)
            {
                for (int i = _roots.Count - 1; i >= 0; i--)
                {
                    if (_roots[i].TryGetTarget(out var target))
                    {
                        aliveRoots.Add(target);
                    }
                    else
                    {
                        _roots.RemoveAt(i);
                    }
                }
            }

            foreach (var root in aliveRoots)
            {
                if (root.DispatcherQueue != null && !root.DispatcherQueue.HasThreadAccess)
                {
                    root.DispatcherQueue.TryEnqueue(() => WalkTree(root, ApplyToElement));
                }
                else
                {
                    WalkTree(root, ApplyToElement);
                }
            }
        }

        private static void WalkTree(DependencyObject root, Action<DependencyObject> visitor)
        {
            var visited = new HashSet<DependencyObject>();
            var queue = new Queue<DependencyObject>();

            void Enqueue(object? candidate)
            {
                if (candidate is DependencyObject dobj && visited.Add(dobj))
                {
                    queue.Enqueue(dobj);
                }
            }

            Enqueue(root);

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                visitor(current);

                try
                {
                    int visualCount = VisualTreeHelper.GetChildrenCount(current);
                    for (int i = 0; i < visualCount; i++)
                    {
                        Enqueue(VisualTreeHelper.GetChild(current, i));
                    }
                }
                catch
                {
                }

                if (current is Panel panel)
                {
                    foreach (var child in panel.Children) Enqueue(child);
                }
                else if (current is Border border)
                {
                    Enqueue(border.Child);
                }
                else if (current is NavigationView nav)
                {
                    foreach (var item in nav.MenuItems) Enqueue(item);
                    foreach (var item in nav.FooterMenuItems) Enqueue(item);
                    Enqueue(nav.Content);
                    Enqueue(nav.Header);
                    Enqueue(nav.PaneHeader);
                    Enqueue(nav.PaneFooter);
                }
                else if (current is NavigationViewItem navItem)
                {
                    foreach (var sub in navItem.MenuItems) Enqueue(sub);
                    Enqueue(navItem.Content);
                }
                else if (current is RadioButtons radioButtons)
                {
                    foreach (var item in radioButtons.Items) Enqueue(item);
                }
                else if (current is ItemsControl itemsControl)
                {
                    foreach (var item in itemsControl.Items) Enqueue(item);
                }
                else if (current is ContentControl contentControl)
                {
                    Enqueue(contentControl.Content);
                }
                else if (current is Viewbox viewbox)
                {
                    Enqueue(viewbox.Child);
                }
            }
        }

        private static void ApplyToElement(DependencyObject d)
        {
            string? key = GetKey(d);
            if (!string.IsNullOrEmpty(key))
            {
                if (d is TextBlock tb)
                {
                    string? orig = (string?)d.GetValue(OriginalTextProperty);
                    if (orig == null && !string.IsNullOrEmpty(tb.Text))
                    {
                        orig = tb.Text;
                        d.SetValue(OriginalTextProperty, orig);
                    }
                    if (orig != null)
                        tb.Text = LocalizationManager.T(key, orig);
                }
                else if (d is ContentControl cc)
                {
                    string? orig = (string?)d.GetValue(OriginalTextProperty);
                    if (orig == null && cc.Content is string s && !string.IsNullOrEmpty(s))
                    {
                        orig = s;
                        d.SetValue(OriginalTextProperty, orig);
                    }
                    if (orig != null)
                        cc.Content = LocalizationManager.T(key, orig);
                }
            }

            string? headerKey = GetHeader(d);
            if (!string.IsNullOrEmpty(headerKey))
            {
                string? orig = (string?)d.GetValue(OriginalHeaderProperty);

                if (d is PasswordBox pb)
                {
                    if (orig == null && pb.Header is string s && !string.IsNullOrEmpty(s)) { orig = s; d.SetValue(OriginalHeaderProperty, orig); }
                    if (orig != null) pb.Header = LocalizationManager.T(headerKey, orig);
                }
                else if (d is TextBox txb)
                {
                    if (orig == null && txb.Header is string s && !string.IsNullOrEmpty(s)) { orig = s; d.SetValue(OriginalHeaderProperty, orig); }
                    if (orig != null) txb.Header = LocalizationManager.T(headerKey, orig);
                }
                else if (d is NumberBox nb)
                {
                    if (orig == null && nb.Header is string s && !string.IsNullOrEmpty(s)) { orig = s; d.SetValue(OriginalHeaderProperty, orig); }
                    if (orig != null) nb.Header = LocalizationManager.T(headerKey, orig);
                }
                else if (d is RadioButtons rb)
                {
                    if (orig == null && rb.Header is string s && !string.IsNullOrEmpty(s)) { orig = s; d.SetValue(OriginalHeaderProperty, orig); }
                    if (orig != null) rb.Header = LocalizationManager.T(headerKey, orig);
                }
                else if (d is ComboBox cb)
                {
                    if (orig == null && cb.Header is string s && !string.IsNullOrEmpty(s)) { orig = s; d.SetValue(OriginalHeaderProperty, orig); }
                    if (orig != null) cb.Header = LocalizationManager.T(headerKey, orig);
                }
            }

            string? placeholderKey = GetPlaceholder(d);
            if (!string.IsNullOrEmpty(placeholderKey))
            {
                string? orig = (string?)d.GetValue(OriginalPlaceholderProperty);

                if (d is PasswordBox pb)
                {
                    if (orig == null && !string.IsNullOrEmpty(pb.PlaceholderText)) { orig = pb.PlaceholderText; d.SetValue(OriginalPlaceholderProperty, orig); }
                    if (orig != null) pb.PlaceholderText = LocalizationManager.T(placeholderKey, orig);
                }
                else if (d is TextBox txb)
                {
                    if (orig == null && !string.IsNullOrEmpty(txb.PlaceholderText)) { orig = txb.PlaceholderText; d.SetValue(OriginalPlaceholderProperty, orig); }
                    if (orig != null) txb.PlaceholderText = LocalizationManager.T(placeholderKey, orig);
                }
            }

            string? tooltipKey = GetTooltip(d);
            if (!string.IsNullOrEmpty(tooltipKey))
            {
                string? orig = (string?)d.GetValue(OriginalTooltipProperty);
                if (orig == null && ToolTipService.GetToolTip(d) is string s && !string.IsNullOrEmpty(s))
                {
                    orig = s;
                    d.SetValue(OriginalTooltipProperty, orig);
                }
                if (orig != null)
                    ToolTipService.SetToolTip(d, LocalizationManager.T(tooltipKey, orig));
            }

            if (d is ToggleSwitch ts)
            {
                string? onKey = GetOnContent(d);
                if (!string.IsNullOrEmpty(onKey))
                {
                    string? orig = (string?)d.GetValue(OriginalOnContentProperty);
                    if (orig == null && ts.OnContent is string s && !string.IsNullOrEmpty(s)) { orig = s; d.SetValue(OriginalOnContentProperty, orig); }
                    if (orig != null) ts.OnContent = LocalizationManager.T(onKey, orig);
                }

                string? offKey = GetOffContent(d);
                if (!string.IsNullOrEmpty(offKey))
                {
                    string? orig = (string?)d.GetValue(OriginalOffContentProperty);
                    if (orig == null && ts.OffContent is string s && !string.IsNullOrEmpty(s)) { orig = s; d.SetValue(OriginalOffContentProperty, orig); }
                    if (orig != null) ts.OffContent = LocalizationManager.T(offKey, orig);
                }
            }
        }
    }
}