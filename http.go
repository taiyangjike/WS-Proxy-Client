package main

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
	port    = flag.Int("port", 1090, "SOCKS5 代理端口")
	passwd  = flag.String("pwd", "password", "密码")
	wssHost = flag.String("wss", "", "websocket地址,[域名]:[端口](非443)")
	ckSize  = flag.Int("chunk", 64, "websocket每一帧的数据大小(KB),可选值:1-1024")
	debug   = flag.Bool("debug", false, "是否输出调试信息")
)

func Debug(err error) {
	if *debug {
		if errLogger == nil {
			errLogger = log.New(os.Stderr, "\033[31m[ERROR]\033[0m ", log.LstdFlags|log.Lshortfile)
		}
		errLogger.Println(err)
	}
}

// PipeConn 保持不变
func PipeConn(ws *websocket.Conn, conn net.Conn) {
	buf := make([]byte, *ckSize*1024)

	go func() {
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
			if _, err := io.CopyBuffer(conn, r, buf); err != nil {
				Debug(err)
				return
			}
		}
	}()

	for {
		n, err := conn.Read(buf)
		if err != nil {
			Debug(err)
			return
		}
		if n > 0 {
			w, err := ws.NextWriter(websocket.BinaryMessage)
			if err != nil {
				Debug(err)
				return
			}
			if _, err = w.Write(buf[:n]); err != nil {
				Debug(err)
				w.Close()
				return
			}
			w.Close()
		}
	}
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

// SetUpTunnel 保持不变
func SetUpTunnel(client net.Conn, target string) {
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
			log.Fatalln("连接websocket出错:", string(body))
		}
		return
	}
	defer ws.Close()

	PipeConn(ws, client)
}

// SOCKS5 常量
const (
	socksVer5        = 5
	socksCmdConnect  = 1
	socksAtypIPv4    = 1
	socksAtypDomain  = 3
	socksAtypIPv6    = 4
	socksAuthNone    = 0
	socksAuthPasswd  = 2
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
		_, err = io.ReadFull(conn, buf[2:2+nMethods])
		if err != nil {
			Debug(err)
			return
		}
	}

	// 选择认证方式：优先无认证（因为我们用 header 中的密码鉴权）
	// 如果客户端支持无认证，就用无认证；否则如果有密码认证，我们也支持（但不做实际校验）
	method := socksAuthNone
	for i := 0; i < nMethods; i++ {
		if buf[2+i] == socksAuthNone {
			method = socksAuthNone
			break
		}
		if buf[2+i] == socksAuthPasswd {
			method = socksAuthPasswd // 备用
		}
	}

	// 回复选择的认证方式
	conn.Write([]byte{socksVer5, byte(method)})

	// 如果选择了密码认证，需要读取用户名/密码（但我们忽略，仅用于兼容）
	if method == socksAuthPasswd {
		// 读取用户名密码子协商
		n, err = io.ReadAtLeast(conn, buf, 2)
		if err != nil || buf[0] != 1 {
			Debug(errors.New("auth subnegotiation failed"))
			return
		}
		ulen := int(buf[1])
		if ulen > 255 {
			return
		}
		_, err = io.ReadFull(conn, buf[:ulen])
		if err != nil {
			return
		}
		plen := int(buf[0]) // 实际上 buf[0] 是下一个字节？需要重新读取
		// 简化：直接读取 plen
		_, err = io.ReadFull(conn, buf[:1])
		if err != nil {
			return
		}
		plen = int(buf[0])
		if plen > 255 {
			return
		}
		_, err = io.ReadFull(conn, buf[:plen])
		if err != nil {
			return
		}
		// 回复认证成功
		conn.Write([]byte{1, 0})
	}

	// 读取 SOCKS5 请求
	n, err = io.ReadAtLeast(conn, buf, 4)
	if err != nil {
		Debug(err)
		return
	}
	if buf[0] != socksVer5 || buf[1] != socksCmdConnect {
		// 只支持 CONNECT
		conn.Write([]byte{socksVer5, 7, 0, 1, 0, 0, 0, 0, 0, 0}) // Command not supported
		return
	}
	atyp := buf[3]

	var host string
	var port uint16

	switch atyp {
	case socksAtypIPv4:
		if n < 8 {
			_, err = io.ReadFull(conn, buf[4:8])
			if err != nil {
				return
			}
		}
		host = net.IP(buf[4:8]).String()
		port = binary.BigEndian.Uint16(buf[8:10])
	case socksAtypDomain:
		domainLen := int(buf[4])
		if n < 5+domainLen+2 {
			_, err = io.ReadFull(conn, buf[5:5+domainLen+2])
			if err != nil {
				return
			}
		}
		host = string(buf[5 : 5+domainLen])
		port = binary.BigEndian.Uint16(buf[5+domainLen : 5+domainLen+2])
	case socksAtypIPv6:
		if n < 20 {
			_, err = io.ReadFull(conn, buf[4:20])
			if err != nil {
				return
			}
		}
		host = net.IP(buf[4:20]).String()
		port = binary.BigEndian.Uint16(buf[20:22])
	default:
		conn.Write([]byte{socksVer5, 8, 0, 1, 0, 0, 0, 0, 0, 0}) // Address type not supported
		return
	}

	target := fmt.Sprintf("%s:%d", host, port)
	log.Printf("SOCKS5 请求: %s\n", target)

	// 回复成功（绑定地址和端口可随意）
	reply := []byte{
		socksVer5, socksReplySuccess, 0, // RSV
		1,                               // ATYP IPv4
		0, 0, 0, 0,                     // bind address (any)
		0, 0,                           // bind port (any)
	}
	conn.Write(reply)

	// 建立隧道
	SetUpTunnel(conn, target)
	// SetUpTunnel 会 close conn，所以这里不用再 defer close
}

func main() {
	flag.Parse()

	regx := regexp.MustCompile(`^[a-zA-Z0-9.-]+(:\d+)?(/.*)?$`)
	if !regx.MatchString(*wssHost) {
		log.Fatalln("websocket地址,[域名]:[端口](非443)")
	}
	if *port < 1 || *port > 65535 {
		log.Fatalln("SOCKS5端口,可选值:1-65535")
	}
	if *ckSize < 1 || *ckSize > 1024 {
		log.Fatalln("websocket每一帧的数据大小(KB),可选值:1-1024")
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		log.Fatalf("监听端口失败: %v", err)
	}
	defer listener.Close()

	log.Printf("SOCKS5代理已启动, 端口: %d", *port)

	for {
		conn, err := listener.Accept()
		if err != nil {
			Debug(err)
			continue
		}
		go handleSOCKS5(conn)
	}
}
