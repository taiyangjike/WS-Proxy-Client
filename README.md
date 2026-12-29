# WS-Proxy-Client
把 Cloudflare Workers 当作 WebSocket 到 TCP 的转发器，用于在受限网络环境下转发 TCP 流量（例如 Telegram MTProto）。
使用命令如下 需要配合 https://github.com/taiyangjike/WS-Proxy-Server
.\proxy.exe -chunk 64 -wss host.example.com:443 -pwd "password"
