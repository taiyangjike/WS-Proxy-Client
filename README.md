# WS-Proxy-Client
把 Cloudflare Workers 当作 WebSocket 到 TCP 的转发器，用于在受限网络环境下转发 TCP 流量（例如 Telegram MTProto）。
使用命令如下 需要配合 https://github.com/taiyangjike/WS-Proxy-Server
## 命令详细
	port    = flag.Int("port", 1090, "SOCKS5 代理端口")
	passwd  = flag.String("pwd", "password", "密码")
	wssHost = flag.String("wss", "", "websocket地址,[域名]:[端口](非443)")
	ckSize  = flag.Int("chunk", 64, "websocket每一帧的数据大小(KB),可选值:1-1024")
	debug   = flag.Bool("debug", false, "是否输出调试信息")
	## 快速开始
.\proxy.exe -chunk 64 -wss host.example.com:443 -pwd "password"
