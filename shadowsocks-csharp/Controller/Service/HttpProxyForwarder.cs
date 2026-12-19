using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Shadowsocks.Model;

namespace Shadowsocks.Controller
{
    /// <summary>
    /// Pure C# HTTP proxy (CONNECT and plain HTTP) forwarder that shares the local port
    /// with the SOCKS5 listener and relays traffic through local SOCKS5 without external privoxy.
    /// </summary>
    internal class HttpProxyForwarder : Listener.Service
    {
        private const int MAX_HEADER_BYTES = 65536;
        private const int PIPE_BUFFER_SIZE = 16384;

        private readonly Configuration _config;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();

        public HttpProxyForwarder(Configuration config)
        {
            _config = config;
        }

        public override bool Handle(byte[] firstPacket, int length, Socket socket, object state)
        {
            if (socket.ProtocolType != ProtocolType.Tcp || length <= 0 || firstPacket[0] == 5)
            {
                return false;
            }

            byte[] initialData = new byte[length];
            Buffer.BlockCopy(firstPacket, 0, initialData, 0, length);

            Task.Run(() => HandleClientAsync(socket, initialData, _cts.Token));
            return true;
        }

        public override void Stop()
        {
            try
            {
                _cts.Cancel();
            }
            catch
            {
            }
        }

        private async Task HandleClientAsync(Socket clientSocket, byte[] initialData, CancellationToken ct)
        {
            Socket socksSocket = null;
            try
            {
                clientSocket.NoDelay = true;

                // Read full HTTP header ending with \r\n\r\n
                using (var headerBuf = new MemoryStream())
                {
                    headerBuf.Write(initialData, 0, initialData.Length);
                    int headerEndIndex = FindHeaderEnd(headerBuf.GetBuffer(), (int)headerBuf.Length);

                    byte[] recvBuf = new byte[4096];
                    while (headerEndIndex < 0)
                    {
                        if (headerBuf.Length >= MAX_HEADER_BYTES)
                        {
                            await SendSimpleResponseAsync(clientSocket, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n");
                            return;
                        }
                        int read = await ReceiveAsync(clientSocket, recvBuf, 0, recvBuf.Length, ct);
                        if (read <= 0)
                        {
                            return;
                        }
                        headerBuf.Write(recvBuf, 0, read);
                        headerEndIndex = FindHeaderEnd(headerBuf.GetBuffer(), (int)headerBuf.Length);
                    }

                    byte[] allBytes = headerBuf.GetBuffer();
                    int totalLen = (int)headerBuf.Length;
                    int bodyOffset = headerEndIndex + 4;
                    int extraLen = totalLen - bodyOffset;

                    string headerText = Encoding.ASCII.GetString(allBytes, 0, headerEndIndex);
                    string[] lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
                    if (lines.Length == 0)
                    {
                        return;
                    }

                    string[] requestLine = lines[0].Split(new[] { ' ' }, 3, StringSplitOptions.RemoveEmptyEntries);
                    if (requestLine.Length < 3)
                    {
                        await SendSimpleResponseAsync(clientSocket, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                        return;
                    }

                    string method = requestLine[0].ToUpperInvariant();
                    string target = requestLine[1];
                    string httpVersion = requestLine[2];

                    string destHost;
                    int destPort;
                    byte[] forwardHeaderBytes = null;

                    if (method == "CONNECT")
                    {
                        if (!TryParseHostPort(target, 443, out destHost, out destPort))
                        {
                            await SendSimpleResponseAsync(clientSocket, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                            return;
                        }
                    }
                    else
                    {
                        string pathAndQuery;
                        if (Uri.TryCreate(target, UriKind.Absolute, out Uri absUri))
                        {
                            destHost = absUri.IdnHost;
                            destPort = absUri.Port;
                            pathAndQuery = absUri.PathAndQuery;
                        }
                        else
                        {
                            string hostHeader = FindHeaderValue(lines, "Host");
                            if (string.IsNullOrEmpty(hostHeader) || !TryParseHostPort(hostHeader, 80, out destHost, out destPort))
                            {
                                await SendSimpleResponseAsync(clientSocket, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                                return;
                            }
                            pathAndQuery = target;
                        }

                        var sb = new StringBuilder();
                        sb.Append(requestLine[0]).Append(' ').Append(pathAndQuery).Append(' ').Append(httpVersion).Append("\r\n");
                        for (int i = 1; i < lines.Length; i++)
                        {
                            string line = lines[i];
                            if (line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase))
                            {
                                string val = line.Substring("Proxy-Connection:".Length).Trim();
                                if (!HasHeader(lines, "Connection"))
                                {
                                    sb.Append("Connection: ").Append(val).Append("\r\n");
                                }
                                continue;
                            }
                            if (line.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase))
                            {
                                continue;
                            }
                            sb.Append(line).Append("\r\n");
                        }
                        sb.Append("\r\n");
                        forwardHeaderBytes = Encoding.ASCII.GetBytes(sb.ToString());
                    }

                    // Connect to local SOCKS5 listener and perform CONNECT handshake
                    socksSocket = await ConnectViaSocks5Async(destHost, destPort, ct);
                    if (socksSocket == null)
                    {
                        await SendSimpleResponseAsync(clientSocket, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                        return;
                    }

                    if (method == "CONNECT")
                    {
                        await SendSimpleResponseAsync(clientSocket, "HTTP/1.1 200 Connection Established\r\n\r\n");
                    }
                    else
                    {
                        await SendAllAsync(socksSocket, forwardHeaderBytes, 0, forwardHeaderBytes.Length, ct);
                    }

                    if (extraLen > 0)
                    {
                        await SendAllAsync(socksSocket, allBytes, bodyOffset, extraLen, ct);
                    }
                }

                // Bidirectional pipe between clientSocket and socksSocket
                Task t1 = PipeAsync(clientSocket, socksSocket, ct);
                Task t2 = PipeAsync(socksSocket, clientSocket, ct);
                await Task.WhenAll(t1, t2);
            }
            catch
            {
            }
            finally
            {
                CloseSocketQuietly(clientSocket);
                CloseSocketQuietly(socksSocket);
            }
        }

        private async Task<Socket> ConnectViaSocks5Async(string destHost, int destPort, CancellationToken ct)
        {
            IPAddress loopback = _config.isIPv6Enabled ? IPAddress.IPv6Loopback : IPAddress.Loopback;
            Socket s = new Socket(loopback.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };

            try
            {
                await Task.Factory.FromAsync(s.BeginConnect, s.EndConnect, loopback, _config.localPort, null);

                // 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
                byte[] greeting = { 0x05, 0x01, 0x00 };
                await SendAllAsync(s, greeting, 0, greeting.Length, ct);

                byte[] greetingResp = new byte[2];
                if (!await ReadExactAsync(s, greetingResp, 0, 2, ct) || greetingResp[0] != 0x05 || greetingResp[1] != 0x00)
                {
                    CloseSocketQuietly(s);
                    return null;
                }

                // 2. CONNECT request
                byte[] addrBytes;
                byte atyp;
                if (IPAddress.TryParse(destHost, out IPAddress ip))
                {
                    addrBytes = ip.GetAddressBytes();
                    atyp = ip.AddressFamily == AddressFamily.InterNetworkV6 ? (byte)0x04 : (byte)0x01;
                }
                else
                {
                    byte[] hostBytes = Encoding.UTF8.GetBytes(destHost);
                    if (hostBytes.Length > 255)
                    {
                        CloseSocketQuietly(s);
                        return null;
                    }
                    atyp = 0x03;
                    addrBytes = new byte[1 + hostBytes.Length];
                    addrBytes[0] = (byte)hostBytes.Length;
                    Buffer.BlockCopy(hostBytes, 0, addrBytes, 1, hostBytes.Length);
                }

                byte[] req = new byte[4 + addrBytes.Length + 2];
                req[0] = 0x05;
                req[1] = 0x01; // CONNECT
                req[2] = 0x00;
                req[3] = atyp;
                Buffer.BlockCopy(addrBytes, 0, req, 4, addrBytes.Length);
                req[4 + addrBytes.Length] = (byte)(destPort >> 8);
                req[4 + addrBytes.Length + 1] = (byte)(destPort & 0xFF);

                await SendAllAsync(s, req, 0, req.Length, ct);

                // 3. Read SOCKS5 reply header (4 bytes) + bound address + 2-byte port
                byte[] repHeader = new byte[4];
                if (!await ReadExactAsync(s, repHeader, 0, 4, ct) || repHeader[1] != 0x00)
                {
                    CloseSocketQuietly(s);
                    return null;
                }

                int bndAddrLen;
                switch (repHeader[3])
                {
                    case 0x01:
                        bndAddrLen = 4;
                        break;
                    case 0x04:
                        bndAddrLen = 16;
                        break;
                    case 0x03:
                        byte[] lenBuf = new byte[1];
                        if (!await ReadExactAsync(s, lenBuf, 0, 1, ct))
                        {
                            CloseSocketQuietly(s);
                            return null;
                        }
                        bndAddrLen = lenBuf[0];
                        break;
                    default:
                        CloseSocketQuietly(s);
                        return null;
                }

                byte[] discard = new byte[bndAddrLen + 2];
                if (!await ReadExactAsync(s, discard, 0, discard.Length, ct))
                {
                    CloseSocketQuietly(s);
                    return null;
                }

                return s;
            }
            catch
            {
                CloseSocketQuietly(s);
                return null;
            }
        }

        private static async Task PipeAsync(Socket src, Socket dst, CancellationToken ct)
        {
            byte[] buf = new byte[PIPE_BUFFER_SIZE];
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    int read = await ReceiveAsync(src, buf, 0, buf.Length, ct);
                    if (read <= 0)
                    {
                        break;
                    }
                    await SendAllAsync(dst, buf, 0, read, ct);
                }
            }
            catch
            {
            }
            finally
            {
                try
                {
                    dst.Shutdown(SocketShutdown.Send);
                }
                catch
                {
                }
            }
        }

        private static int FindHeaderEnd(byte[] buf, int length)
        {
            for (int i = 0; i <= length - 4; i++)
            {
                if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                {
                    return i;
                }
            }
            return -1;
        }

        private static string FindHeaderValue(string[] lines, string name)
        {
            string prefix = name + ":";
            for (int i = 1; i < lines.Length; i++)
            {
                if (lines[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return lines[i].Substring(prefix.Length).Trim();
                }
            }
            return null;
        }

        private static bool HasHeader(string[] lines, string name)
        {
            string prefix = name + ":";
            for (int i = 1; i < lines.Length; i++)
            {
                if (lines[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool TryParseHostPort(string input, int defaultPort, out string host, out int port)
        {
            host = null;
            port = defaultPort;
            if (string.IsNullOrWhiteSpace(input))
            {
                return false;
            }
            input = input.Trim();
            if (input.StartsWith("["))
            {
                int closeBracket = input.IndexOf(']');
                if (closeBracket < 0) return false;
                host = input.Substring(1, closeBracket - 1);
                if (closeBracket + 1 < input.Length && input[closeBracket + 1] == ':')
                {
                    return int.TryParse(input.Substring(closeBracket + 2), out port) && port > 0 && port <= 65535;
                }
                return true;
            }

            int colon = input.LastIndexOf(':');
            if (colon > 0)
            {
                host = input.Substring(0, colon);
                return int.TryParse(input.Substring(colon + 1), out port) && port > 0 && port <= 65535;
            }

            host = input;
            return true;
        }

        private static Task<int> ReceiveAsync(Socket socket, byte[] buffer, int offset, int size, CancellationToken ct)
        {
            if (ct.IsCancellationRequested)
            {
                return Task.FromResult(0);
            }
            return Task.Factory.FromAsync(
                (cb, state) => socket.BeginReceive(buffer, offset, size, SocketFlags.None, cb, state),
                ar => socket.EndReceive(ar),
                null);
        }

        private static async Task SendAllAsync(Socket socket, byte[] buffer, int offset, int size, CancellationToken ct)
        {
            int sentTotal = 0;
            while (sentTotal < size && !ct.IsCancellationRequested)
            {
                int sent = await Task.Factory.FromAsync(
                    (cb, state) => socket.BeginSend(buffer, offset + sentTotal, size - sentTotal, SocketFlags.None, cb, state),
                    ar => socket.EndSend(ar),
                    null);
                if (sent <= 0)
                {
                    throw new IOException("Socket closed during send");
                }
                sentTotal += sent;
            }
        }

        private static async Task<bool> ReadExactAsync(Socket socket, byte[] buffer, int offset, int size, CancellationToken ct)
        {
            int readTotal = 0;
            while (readTotal < size)
            {
                int read = await ReceiveAsync(socket, buffer, offset + readTotal, size - readTotal, ct);
                if (read <= 0)
                {
                    return false;
                }
                readTotal += read;
            }
            return true;
        }

        private static Task SendSimpleResponseAsync(Socket socket, string response)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(response);
            return SendAllAsync(socket, bytes, 0, bytes.Length, CancellationToken.None);
        }

        private static void CloseSocketQuietly(Socket socket)
        {
            if (socket == null) return;
            try { socket.Shutdown(SocketShutdown.Both); } catch { }
            try { socket.Close(); } catch { }
        }
    }
}
