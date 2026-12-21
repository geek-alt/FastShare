using System;

namespace FastShare.Windows
{
    internal static class Program
    {
        [STAThread]
        public static int Main()
        {
            FastShareApp app = new FastShareApp();
            return app.Run();
        }
    }
}
