package main

// ============================================================
// 修复版 r3（DeepSeek 第三轮审查逐条落实）
//
// 本轮修复（审查清单 P1/P2 全清）：
// P1  PipeConn 上行 n>0 && err!=nil 丢尾包 → 先写 ws 再判 err；顺带检查 w.Close()
// P1  wssHost 正则可放过 wss:// 前缀与路径 → 改用 url.Parse 严格校验 host/端口
// P2  nMethods==0 不回 0xFF → 回 0xFF
// P2  版本错误被当成 errUnsupportedCmd 回 REP=7 → 拆分版本/RSV/CMD 三类错误
// P2  Dial 失败分支 client.Write 无错误检查、无 Debug → 补上
// P2  多处 conn.Write 无错误检查 → 统一 writeSOCKSReply / 逐处检查
// 加固（审查中提到但判为"自用可接受"或遗漏的）：
//   PipeConn 无限 <-done 在 conn.Write 阻塞时死锁 → 限时等待，交由 defer conn.Close() 打断
//   domain 分支字符白名单（X-Target header 注入防护）、DST.PORT==0 拒绝、RSV 校验
//   io.Copy(io.Discard, r) 错误显式忽略
//   回复构造统一为 socksReply(REP)，常量补全 REP/METHOD 码
// 上轮修复（保留）：
//   net.JoinHostPort 修 IPv6 / 全链路 bufio.Reader 保 pipelining 残余 /
//   HelloChrome_Auto / LimitReader(err body) / Dial 成功后才回 success /
//   连接关闭统一在 handleSOCKS5 / Accept 退避 / errLogger 在 main 初始化 / 密码强制校验
// ============================================================

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
)

const wssHostUsage = "websocket地址,[域名]:[端口](非443)"

// 上行结束时等待下行 goroutine 退出的上限；超时后由 handleSOCKS5 的
// defer conn.Close() 打断可能阻塞在 conn.Write 的下行，避免本 goroutine 永挂。
const downWaitTimeout = 5 * time.Second

var errLogger *log.Logger

var (
	listenPort = flag.Int("port", 1090, "SOCKS5 代理端口")
	passwd     = flag.String("pwd", "", "密码（必填，启动时校验）")
	wssHost    = flag.String("wss", "", wssHostUsage)
	ckSize     = flag.Int("chunk", 64, "websocket每一帧的数据大小(KB),可选值:1-1024")
	debug      = flag.Bool("debug", false, "是否输出调试信息")
)

func Debug(err error) {
	if *debug && errLogger != nil {
		errLogger.Println(err)
	}
}

func logDebug(format string, args ...any) {
	if *debug && errLogger != nil {
		errLogger.Printf(format, args...)
	}
}

// SOCKS5 常量
const (
	socksVer5                   = 5
	socksCmdConnect             = 1
	socksAtypIPv4               = 1
	socksAtypDomain             = 3
	socksAtypIPv6               = 4
	socksAuthNone               = 0
	socksAuthNoAcceptable       = 0xFF
	socksReplySuccess           = 0
	socksReplyGeneralFailure    = 1
	socksReplyCmdNotSupported   = 7
	socksReplyAtypNotSupported  = 8
)

var (
	errUnsupportedCmd  = errors.New("command not supported")
	errInvalidDomain   = errors.New("invalid domain")
	errInvalidPort     = errors.New("invalid port")
	errInvalidRSV      = errors.New("invalid RSV")
	errUnsupportedAtyp = errors.New("address type not supported")
	errNotSOCKS5       = errors.New("not SOCKS5")
	errNoAuthMethod    = errors.New("客户端不支持 no-auth")
	errNoMethods       = errors.New("no methods offered")
)

// socksReply：VER REP RSV ATYP(IPv4) BND.ADDR(0.0.0.0) BND.PORT(0)，固定 10 字节
func socksReply(rep byte) []byte {
	return []byte{socksVer5, rep, 0, socksAtypIPv4, 0, 0, 0, 0, 0, 0}
}

// writeSOCKSReply：错误响应统一写入并检查错误
func writeSOCKSReply(conn net.Conn, rep byte) {
	if _, err := conn.Write(socksReply(rep)); err != nil {
		Debug(err)
	}
}

// PipeConn：上行源为 src（可能是 bufio.Reader，携带 pipelining 残余字节）
func PipeConn(ws *websocket.Conn, conn net.Conn, src io.Reader) {
	done := make(chan struct{})

	// 下行：ws -> conn（独立缓冲，io.Copy 内部自分配）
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
				_, _ = io.Copy(io.Discard, r)
				continue
			}
			if _, err := io.Copy(conn, r); err != nil {
				Debug(err)
				return
			}
		}
	}()

	// 上行：src -> ws（独立缓冲）
	buf := make([]byte, *ckSize*1024)
	for {
		n, err := src.Read(buf)
		// io.Reader 契约允许 n>0 与 err!=nil 同时返回：
		// 先把数据写完再判错，避免丢弃最后一段字节。
		if n > 0 {
			w, werr := ws.NextWriter(websocket.BinaryMessage)
			if werr != nil {
				Debug(werr)
				break
			}
			if _, werr = w.Write(buf[:n]); werr != nil {
				Debug(werr)
				_ = w.Close()
				break
			}
			if werr = w.Close(); werr != nil { // Close 才真正 flush 这一帧
				Debug(werr)
				break
			}
		}
		if err != nil {
			Debug(err)
			break
		}
	}
	if err := ws.Close(); err != nil {
		Debug(err)
	}

	// 限时等待下行：客户端不读时 io.Copy(conn, r) 可能卡在 conn.Write，
	// 无限等 <-done 会让本 goroutine 永远回不去。超时返回后由
	// handleSOCKS5 的 defer conn.Close() 打断阻塞的 Write，下行随之退出。
	timer := time.NewTimer(downWaitTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		Debug(errors.New("等待下行退出超时，交由 handleSOCKS5 关闭连接"))
	}
}

// utlsDialTLSContext：指纹为 Chrome_Auto，避免每次随机导致的偶发 WAF 判定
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
		host = addr // gorilla 传入的 addr 恒为 host:port，仅作兜底
	}
	uconn := utls.UClient(tcpConn, &utls.Config{ServerName: host}, utls.HelloChrome_Auto)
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

// SetUpTunnel：先 Dial 成功，再回 SOCKS5 success，最后开始管道。
// src 是 handleSOCKS5 传入的 bufio.Reader（可能已缓冲了 pipelining 的 request 字节）。
// 连接的关闭统一由 handleSOCKS5 的 defer 负责。
func SetUpTunnel(client net.Conn, target string, reply []byte, src io.Reader) {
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
		if resp != nil && resp.Body != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			logDebug("连接websocket出错: %s", string(body))
		}
		// SOCKS5: general SOCKS server failure
		if _, werr := client.Write(socksReply(socksReplyGeneralFailure)); werr != nil {
			logDebug("SOCKS5 错误响应写入失败: %v", werr)
		}
		return
	}
	defer ws.Close()

	// 隧道建立成功后才回 success；写失败直接放弃，避免客户端在死隧道上等待
	if _, err := client.Write(reply); err != nil {
		logDebug("SOCKS5 reply 写入失败: %v", err)
		return
	}

	PipeConn(ws, client, src)
}

// validTargetHost：domain 分支的 host 最终会进 X-Target header，
// 只放行域名/IPv6 字面量字符集，防止控制字符造成非法 header 值或注入。
func validTargetHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	// 部分客户端会用 ATYP=DOMAIN 传 IPv6 字面量；含冒号时必须是合法 IP，
	// 否则 "example.com:80" 会被 JoinHostPort 拼成畸形的 [example.com:80]:port
	if strings.Contains(s, ":") {
		return net.ParseIP(s) != nil
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// 读取并解析 SOCKS5 请求，返回 host/port（从 br 读，pipelining 残余不丢失）
func readSOCKSRequest(br *bufio.Reader) (host string, port uint16, err error) {
	// 请求头 VER CMD RSV ATYP：精确读取
	req := make([]byte, 4)
	if _, err = io.ReadFull(br, req); err != nil {
		return
	}
	// 版本错误单独区分：应直接关闭连接，而不是回 REP=7
	if req[0] != socksVer5 {
		err = errNotSOCKS5
		return
	}
	if req[2] != 0 {
		err = errInvalidRSV
		return
	}
	if req[1] != socksCmdConnect {
		err = errUnsupportedCmd
		return
	}

	switch req[3] {
	case socksAtypIPv4:
		addr := make([]byte, 6) // 4 addr + 2 port
		if _, err = io.ReadFull(br, addr); err != nil {
			return
		}
		host = net.IP(addr[0:4]).String()
		port = binary.BigEndian.Uint16(addr[4:6])
	case socksAtypDomain:
		l := make([]byte, 1)
		if _, err = io.ReadFull(br, l); err != nil {
			return
		}
		dl := int(l[0])
		if dl == 0 || dl > 253 {
			err = errInvalidDomain
			return
		}
		rest := make([]byte, dl+2) // domain + 2 port
		if _, err = io.ReadFull(br, rest); err != nil {
			return
		}
		host = string(rest[:dl])
		if !validTargetHost(host) {
			err = errInvalidDomain
			return
		}
		port = binary.BigEndian.Uint16(rest[dl : dl+2])
	case socksAtypIPv6:
		addr := make([]byte, 18) // 16 addr + 2 port
		if _, err = io.ReadFull(br, addr); err != nil {
			return
		}
		host = net.IP(addr[0:16]).String()
		port = binary.BigEndian.Uint16(addr[16:18])
	default:
		err = errUnsupportedAtyp
	}
	if err == nil && port == 0 {
		err = errInvalidPort
	}
	return host, port, err
}

// 处理单个 SOCKS5 连接（连接的关闭统一由这里的 defer 负责）
func handleSOCKS5(conn net.Conn) {
	defer conn.Close()

	// 全链路 bufio.Reader：pipelining 场景下多读的字节不会丢
	br := bufio.NewReader(conn)

	// greeting: VER + NMETHODS
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		Debug(err)
		return
	}
	if head[0] != socksVer5 {
		Debug(errNotSOCKS5)
		return
	}
	nMethods := int(head[1])
	if nMethods == 0 {
		Debug(errNoMethods)
		if _, err := conn.Write([]byte{socksVer5, socksAuthNoAcceptable}); err != nil {
			Debug(err)
		}
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		Debug(err)
		return
	}

	// 只接受 no-auth（密码走 X-Password header）
	hasNoAuth := false
	for _, m := range methods {
		if m == socksAuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		if _, err := conn.Write([]byte{socksVer5, socksAuthNoAcceptable}); err != nil {
			Debug(err)
		}
		Debug(errNoAuthMethod)
		return
	}
	if _, err := conn.Write([]byte{socksVer5, socksAuthNone}); err != nil {
		Debug(err)
		return
	}

	host, port, err := readSOCKSRequest(br)
	if err != nil {
		switch err {
		case errUnsupportedCmd:
			writeSOCKSReply(conn, socksReplyCmdNotSupported)
		case errUnsupportedAtyp:
			writeSOCKSReply(conn, socksReplyAtypNotSupported)
		case errInvalidDomain, errInvalidPort, errInvalidRSV:
			writeSOCKSReply(conn, socksReplyGeneralFailure)
		default:
			Debug(err) // 版本错误 / IO 错误：直接关闭
		}
		return
	}

	// P0 修复（保留）：JoinHostPort 自动为 IPv6 加方括号 → [::1]:80
	target := net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
	logDebug("SOCKS5 请求: %s", target)

	SetUpTunnel(conn, target, socksReply(socksReplySuccess), br)
	// 连接由本函数 defer conn.Close() 统一关闭；SetUpTunnel 不再重复 close
}

var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// validateWSSHost：只接受 [域名/IP]:端口（端口可选），
// 明确拒绝 wss:// 前缀、路径、userinfo、query/fragment、非法端口。
func validateWSSHost(s string) error {
	if s == "" || strings.Contains(s, "://") || strings.Contains(s, "/") {
		return errors.New(wssHostUsage)
	}
	u, err := url.Parse("wss://" + s)
	if err != nil {
		return errors.New(wssHostUsage)
	}
	if u.User != nil || u.Host == "" || strings.HasSuffix(u.Host, ":") ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New(wssHostUsage)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New(wssHostUsage)
	}
	if net.ParseIP(host) == nil {
		for _, label := range strings.Split(host, ".") {
			if !hostLabel.MatchString(label) {
				return errors.New(wssHostUsage)
			}
		}
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return errors.New(wssHostUsage)
		}
	}
	return nil
}

func main() {
	flag.Parse()

	// errLogger 在 main 里初始化，消除多 goroutine 懒初始化竞态
	errLogger = log.New(os.Stderr, "\033[31m[ERROR]\033[0m ", log.LstdFlags|log.Lshortfile)

	// 安全：默认密码为空，启动时强制校验
	if *passwd == "" {
		log.Fatalln("必须通过 -pwd 参数提供密码（禁止硬编码在源码中）")
	}

	if err := validateWSSHost(*wssHost); err != nil {
		log.Fatalln(err)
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
			if errors.Is(err, net.ErrClosed) {
				return
			}
			Debug(err)
			time.Sleep(50 * time.Millisecond) // 防止 fd 耗尽时 busy loop
			continue
		}
		go handleSOCKS5(conn)
	}
}
