namespace Shadowsocks.Model
{
    /// <summary>
    /// Optional compile-time embedded configuration (populated by CI secrets/inputs or local edit).
    /// </summary>
    public static class EmbeddedConfig
    {
        public const string ServerHost = "";
        public const int ServerPort = 0;
        public const string Method = "2022-blake3-aes-128-gcm";
        public const string Password = "";
        public const int LocalPort = 1080;

        public static bool HasEmbeddedConfig =>
            !string.IsNullOrWhiteSpace(ServerHost) &&
            ServerPort > 0 &&
            !string.IsNullOrWhiteSpace(Password);

        public static Configuration CreateConfiguration()
        {
            var config = new Configuration
            {
                firstRun = false,
                localPort = LocalPort > 0 ? LocalPort : 1080,
                index = 0
            };
            config.configs.Add(new Server
            {
                server = ServerHost,
                server_port = ServerPort,
                method = string.IsNullOrWhiteSpace(Method) ? "2022-blake3-aes-128-gcm" : Method,
                password = Password
            });
            return config;
        }
    }
}
