// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace System.Net.Tests
{
    // Regression tests for the bounded drain in HttpListenerRequest.FlushInput (managed
    // implementation). Without a total deadline and byte cap, a client that dribbles an
    // unread request body pins a server thread for as long as it keeps the connection open.
    [ConditionalClass(typeof(FlushInputTests), nameof(IsManagedImplementation))]
    public class FlushInputTests
    {
        // Reserve a port without keeping a registration alive (the managed implementation rejects
        // duplicate registrations, and the test needs to set TimeoutManager before Start).
        private static readonly int _port = ReservePort();

        public static bool IsManagedImplementation => !Helpers.IsWindowsImplementation;

        private static int ReservePort()
        {
            var factory = new HttpListenerFactory();
            int port = factory.Port;
            factory.Dispose();
            return port;
        }

        private static TcpClient Connect()
        {
            AddressFamily addressFamily = Socket.OSSupportsIPv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            var client = new TcpClient(addressFamily);
            client.Connect("localhost", _port);
            return client;
        }

        private static bool FlushInput(HttpListenerRequest request)
        {
            MethodInfo method = typeof(HttpListenerRequest).GetMethod("FlushInput", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(method);
            return (bool)method.Invoke(request, Array.Empty<object>());
        }

        private static async Task<int> ReadUntilEndOrTimeoutAsync(Stream stream, byte[] buffer)
        {
            // Reads until the peer closes or 2s pass. Returns bytes read; a timeout means "still open".
            int total = 0;
            var timeout = TimeSpan.FromSeconds(2);
            while (true)
            {
                Task<int> read = stream.ReadAsync(buffer.AsMemory(total)).AsTask();
                if (await Task.WhenAny(read, Task.Delay(timeout)) != read)
                {
                    return -1; // connection still open after timeout
                }

                int n = await read;
                if (n == 0)
                {
                    return total;
                }

                total += n;
            }
        }

        [Fact]
        public static async Task ResponseClose_UnreadBody_ClosesConnectionAtDrainDeadline()
        {
            string listeningUrl = $"http://localhost:{_port}/";
            using HttpListener listener = new HttpListener();
            listener.Prefixes.Add(listeningUrl);
            // Bound the drain budget so the test does not wait for the internal default.
            listener.TimeoutManager.DrainEntityBody = TimeSpan.FromSeconds(2);
            listener.Start();

            _ = Task.Run(async () =>
            {
                HttpListenerContext context = await listener.GetContextAsync();
                // The app never reads the request body and closes normally (force=false), which
                // runs FlushInput before reusing the connection.
                byte[] response = Encoding.ASCII.GetBytes("ok");
                context.Response.ContentLength64 = response.Length;
                await context.Response.OutputStream.WriteAsync(response);
                context.Response.Close();
            });

            using TcpClient client = Connect();
            NetworkStream net = client.GetStream();

            // Announce 100 bytes and send 1: the drain can never complete.
            await net.WriteAsync(Encoding.ASCII.GetBytes(
                $"POST / HTTP/1.1\r\nHost: localhost:{_port}\r\nContent-Length: 100\r\n\r\na"));
            await net.FlushAsync();

            // The response must arrive, then the server must close the connection at the drain
            // deadline. Base behavior: the response arrives but the connection is held open
            // indefinitely while it waits for the rest of the body (a pinned thread per client).
            byte[] buffer = new byte[256];
            int total = 0;
            var deadline = DateTime.UtcNow.AddSeconds(15);
            bool closed = false;
            while (DateTime.UtcNow < deadline)
            {
                Task<int> read = net.ReadAsync(buffer.AsMemory(total)).AsTask();
                if (await Task.WhenAny(read, Task.Delay(200)) != read)
                {
                    continue;
                }

                int n;
                try
                {
                    n = await read;
                }
                catch (IOException)
                {
                    // RST from the server counts as a close.
                    closed = true;
                    break;
                }
                if (n == 0)
                {
                    closed = true;
                    break;
                }
                total += n;
            }

            string raw = Encoding.ASCII.GetString(buffer, 0, total);
            Assert.StartsWith("HTTP/1.1 200", raw.Split('\r')[0]);
            Assert.True(closed, "server kept the connection open past the drain deadline");
        }
    }
}
