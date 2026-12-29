package main

// ============================================================
// 修复版（按 DeepSeek 审查意见逐条落实）
//
// P0-1 log.Fatalln 杀进程        → Debug/return + 向客户端回失败
// P0-2 PipeConn 上下游共用 buf   → 下行改 io.Copy（独立缓冲）
// P0-3 SOCKS5 请求解析端口可能为0 → 全部改 io.ReadFull 精确读取
// P1-4 先回 success 再建隧道     → 挪到 Dial 成功后
// P1-5 密码子协商乱逻辑          → 只接受 no-auth，否则 0xFF 拒绝
// 小问题：
//   methods 读取下标（buf[n:...] 按已读偏移续读）
//   errLogger 挪到 main 初始化
//   正则支持 [IPv6] 字面量
//   log.Printf 挂 debug 开关
//   port 改名 listenPort 消除 shadow 隐患
// 安全：
//   默认密码改为空，启动时强制校验（防止硬编码密码上库）
// ============================================================

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
)

var errLogger *log.Logger

var (
	listenPort = flag.Int("port", 1090, "SOCKS5 代理端口")
	passwd     = flag.String("pwd", "", "密码（必填，启动时校验）")
	wssHost    = flag.String("wss", "", "websocket地址,[域名]:[端口](非443)")
	ckSize     = flag.Int("chunk", 64, "websocket每一帧的数据大小(KB),可选值:1-1024")
	debug      = flag.Bool("debug", false, "是否输出调试信息")
)

func Debug(err error) {
	if *debug && errLogger != nil {
		errLogger.Println(err)
	}
}

// PipeConn：下行改用 io.Copy（内部自分配缓冲），与上行 buf 彻底分离，消除数据竞争
func PipeConn(ws *websocket.Conn, conn net.Conn) {
	done := make(chan struct{})

	// 下行：ws -> conn（独立缓冲）
	go func() {
		defer close(done)
		defer conn.Close()
		for {
			mt, r, err := ws.NextReader()
			if err != nil {
				Debug(err)
				return
			}
			if mt != websocket.BinaryMessage {
				io.Copy(io.Discard, r)
				continue
			}
			if _, err := io.Copy(conn, r); err != nil {
				Debug(err)
				return
			}
		}
	}()

	// 上行：conn -> ws（独立缓冲）
	buf := make([]byte, *ckSize*1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			Debug(err)
			break
		}
		if n > 0 {
			w, err := ws.NextWriter(websocket.BinaryMessage)
			if err != nil {
				Debug(err)
				break
			}
			if _, err = w.Write(buf[:n]); err != nil {
				Debug(err)
				w.Close()
				break
			}
			w.Close()
		}
	}
	ws.Close()
	<-done
}

// utlsDialTLSContext 保持不变
func utlsDialTLSContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	tcpConn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		Debug(err)
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		Debug(err)
		host = addr
	}
	uconn := utls.UClient(tcpConn, &utls.Config{ServerName: host}, utls.HelloRandomized)
	if dl, ok := ctx.Deadline(); ok {
		_ = uconn.SetDeadline(dl)
	}
	if err := uconn.Handshake(); err != nil {
		Debug(err)
		tcpConn.Close()
		return nil, err
	}
	_ = uconn.SetDeadline(time.Time{})
	return uconn, nil
}

// SetUpTunnel：先 Dial 成功，再回 SOCKS5 success，最后开始管道
func SetUpTunnel(client net.Conn, target string, reply []byte) {
	defer client.Close()

	header := make(http.Header)
	header.Set("X-Target", target)
	header.Set("X-Password", *passwd)

	dialer := websocket.Dialer{
		NetDialTLSContext: utlsDialTLSContext,
		HandshakeTimeout:  30 * time.Second,
	}

	ws, resp, err := dialer.Dial("wss://"+*wssHost, header)
	if err != nil {
		Debug(err)
		if resp != nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			// P0-1：不再 Fatalln，只记录并给客户端回失败
			Debug(errors.New("连接websocket出错: " + string(body)))
		}
		// SOCKS5: general SOCKS server failure
		client.Write([]byte{socksVer5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer ws.Close()

	// P1-4：隧道建立成功后才回 success
	client.Write(reply)

	PipeConn(ws, client)
}

// SOCKS5 常量
const (
	socksVer5         = 5
	socksCmdConnect   = 1
	socksAtypIPv4     = 1
	socksAtypDomain   = 3
	socksAtypIPv6     = 4
	socksAuthNone     = 0
	socksReplySuccess = 0
)

// 处理单个 SOCKS5 连接
func handleSOCKS5(conn net.Conn) {
	defer conn.Close()

	// 读取客户端支持的认证方法
	buf := make([]byte, 257)
	n, err := io.ReadAtLeast(conn, buf, 2)
	if err != nil {
		Debug(err)
		return
	}
	if buf[0] != socksVer5 {
		Debug(errors.New("not SOCKS5"))
		return
	}
	nMethods := int(buf[1])
	if n < 2+nMethods {
		// 小问题修复：从已读偏移 n 继续读，而不是覆盖 buf[2:...]
		if _, err = io.ReadFull(conn, buf[n:2+nMethods]); err != nil {
			Debug(err)
			return
		}
	}

	// P1-5：密码走 X-Password header，SOCKS5 层只接受 no-auth
	hasNoAuth := false
	for i := 0; i < nMethods; i++ {
		if buf[2+i] == socksAuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		// 0xFF = no acceptable methods
		conn.Write([]byte{socksVer5, 0xFF})
		Debug(errors.New("客户端不支持 no-auth，拒绝连接"))
		return
	}
	conn.Write([]byte{socksVer5, socksAuthNone})

	// 读取 SOCKS5 请求头 VER CMD RSV ATYP
	// P0-3：精确读取，不再用 ReadAtLeast 的"至少N字节"导致端口读到 0
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		Debug(err)
		return
	}
	if buf[0] != socksVer5 || buf[1] != socksCmdConnect {
		// 只支持 CONNECT
		conn.Write([]byte{socksVer5, 7, 0, 1, 0, 0, 0, 0, 0, 0}) // Command not supported
		return
	}

	var host string
	var port uint16

	switch buf[3] {
	case socksAtypIPv4:
		// 4 addr + 2 port
		if _, err := io.ReadFull(conn, buf[:6]); err != nil {
			Debug(err)
			return
		}
		host = net.IP(buf[0:4]).String()
		port = binary.BigEndian.Uint16(buf[4:6])
	case socksAtypDomain:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil { // domain length
			Debug(err)
			return
		}
		dl := int(buf[0])
		if dl == 0 || dl > 253 {
			Debug(errors.New("invalid domain length"))
			return
		}
		// domain + 2 port
		if _, err := io.ReadFull(conn, buf[:dl+2]); err != nil {
			Debug(err)
			return
		}
		host = string(buf[:dl])
		port = binary.BigEndian.Uint16(buf[dl : dl+2])
	case socksAtypIPv6:
		// 16 addr + 2 port
		if _, err := io.ReadFull(conn, buf[:18]); err != nil {
			Debug(err)
			return
		}
		host = net.IP(buf[0:16]).String()
		port = binary.BigEndian.Uint16(buf[16:18])
	default:
		conn.Write([]byte{socksVer5, 8, 0, 1, 0, 0, 0, 0, 0, 0}) // Address type not supported
		return
	}

	target := fmt.Sprintf("%s:%d", host, port)
	if *debug {
		log.Printf("SOCKS5 请求: %s\n", target)
	}

	// 回复成功（绑定地址和端口可随意）——注意：此刻还不能发！
	// P1-4：reply 由 SetUpTunnel 在 ws Dial 成功后发出
	reply := []byte{
		socksVer5, socksReplySuccess, 0, // RSV
		1,         // ATYP IPv4
		0, 0, 0, 0, // bind address (any)
		0, 0, // bind port (any)
	}

	SetUpTunnel(conn, target, reply)
	// SetUpTunnel 会 close conn，所以这里不用再 defer close
}

func main() {
	flag.Parse()

	// errLogger 在 main 里初始化，消除多 goroutine 懒初始化竞态
	errLogger = log.New(os.Stderr, "\033[31m[ERROR]\033[0m ", log.LstdFlags|log.Lshortfile)

	// 安全：默认密码为空，启动时强制校验
	if *passwd == "" {
		log.Fatalln("必须通过 -pwd 参数提供密码（禁止硬编码在源码中）")
	}

	// 正则扩展：支持 [IPv6]:端口 字面量
	regx := regexp.MustCompile(`^\[?[a-zA-Z0-9.:\-\]]+\]?(:\d+)?(/.*)?$`)
	if !regx.MatchString(*wssHost) {
		log.Fatalln("websocket地址,[域名]:[端口](非443)")
	}
	if *listenPort < 1 || *listenPort > 65535 {
		log.Fatalln("SOCKS5端口,可选值:1-65535")
	}
	if *ckSize < 1 || *ckSize > 1024 {
		log.Fatalln("websocket每一帧的数据大小(KB),可选值:1-1024")
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", *listenPort))
	if err != nil {
		log.Fatalf("监听端口失败: %v", err)
	}
	defer listener.Close()

	log.Printf("SOCKS5代理已启动, 端口: %d", *listenPort)

	for {
		conn, err := listener.Accept()
		if err != nil {
			Debug(err)
			continue
		}
		go handleSOCKS5(conn)
	}
}
