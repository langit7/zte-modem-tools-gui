using Avalonia;
using Avalonia.Media;

namespace ZteModemGui;

internal static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        var builder = AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();

        if (OperatingSystem.IsLinux())
        {
            // Use a bundled face when Linux cannot resolve a usable system default.
            builder.With(new FontManagerOptions
            {
                DefaultFamilyName = "fonts:Inter#Inter, DejaVu Sans, Liberation Sans, Noto Sans"
            });
        }

        builder.StartWithClassicDesktopLifetime(args);
    }
}
