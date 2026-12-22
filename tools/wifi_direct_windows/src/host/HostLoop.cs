using System;
using System.IO;

namespace FastShare.WiFiDirect.Windows.Host
{
    public static class DirectBridgeHostLoop
    {
        /// <summary>
        /// Reads newline-delimited commands and writes exactly one compact JSON reply
        /// line per non-empty request line. EOF performs bounded cleanup and emits no
        /// extra reply. Nothing is logged to stdout or stderr.
        /// </summary>
        public static void Run(TextReader input, TextWriter output, DirectBridgeEngine engine)
        {
            if (input == null) throw new ArgumentNullException("input");
            if (output == null) throw new ArgumentNullException("output");
            if (engine == null) throw new ArgumentNullException("engine");

            string line;
            while ((line = input.ReadLine()) != null)
            {
                if (line.Length == 0) continue;
                string reply = engine.HandleLine(line);
                output.Write(reply);
                output.Write('\n');
                output.Flush();
            }
            engine.Shutdown();
        }
    }
}
