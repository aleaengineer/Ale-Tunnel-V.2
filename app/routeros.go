package app

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// RouterOSError is raised for RouterOS API errors.
type RouterOSError struct{ msg string }

func (e *RouterOSError) Error() string { return e.msg }

type RouterOSClient struct {
	conn     net.Conn
	username string
	password string
	timeout  time.Duration
}

func NewRouterOSClient(host string, port int, username string, password string, timeout time.Duration) (*RouterOSClient, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil, err
	}
	c := &RouterOSClient{
		conn:     conn,
		username: username,
		password: password,
		timeout:  timeout,
	}
	if err := c.login(); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *RouterOSClient) Close() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}

func (c *RouterOSClient) encodeLen(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	if length < 0x4000 {
		v := length | 0x8000
		return []byte{byte(v >> 8), byte(v)}
	}
	if length < 0x200000 {
		v := length | 0xC00000
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	}
	if length < 0x10000000 {
		v := length | 0xE0000000
		return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
	return append([]byte{0xF0}, byte(length>>24), byte((length>>16)&0xFF), byte((length>>8)&0xFF), byte(length&0xFF))
}

func (c *RouterOSClient) readExact(n int) ([]byte, error) {
	buf := make([]byte, n)
	total := 0
	for total < n {
		nr, err := c.conn.Read(buf[total:])
		total += nr
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func (c *RouterOSClient) readLen() (int, error) {
	b0, err := c.readExact(1)
	if err != nil {
		return 0, err
	}
	if (b0[0] & 0x80) == 0 {
		return int(b0[0]), nil
	}
	if (b0[0] & 0xC0) == 0x80 {
		b1, err := c.readExact(1)
		if err != nil {
			return 0, err
		}
		return (int(b0[0]&0x3F) << 8) | int(b1[0]), nil
	}
	if (b0[0] & 0xE0) == 0xC0 {
		b, err := c.readExact(2)
		if err != nil {
			return 0, err
		}
		return (int(b0[0]&0x1F) << 16) | (int(b[0]) << 8) | int(b[1]), nil
	}
	if (b0[0] & 0xF0) == 0xE0 {
		b, err := c.readExact(3)
		if err != nil {
			return 0, err
		}
		return (int(b0[0]&0x0F) << 24) | (int(b[0]) << 16) | (int(b[1]) << 8) | int(b[2]), nil
	}
	b, err := c.readExact(4)
	if err != nil {
		return 0, err
	}
	return int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3]), nil
}

func (c *RouterOSClient) writeSentence(words []string) {
	payload := []byte{}
	for _, w := range words {
		wb := []byte(w)
		payload = append(payload, c.encodeLen(len(wb))...)
		payload = append(payload, wb...)
	}
	payload = append(payload, 0)
	if _, err := c.conn.Write(payload); err != nil {
		panic(err)
	}
}

func (c *RouterOSClient) readResponse() ([]map[string]string, error) {
	items := []map[string]string{}
	var errorsList []string
	for {
		sentence := []string{}
		for {
			length, err := c.readLen()
			if err != nil {
				return nil, err
			}
			if length == 0 {
				break
			}
			b, err := c.readExact(length)
			if err != nil {
				return nil, err
			}
			sentence = append(sentence, string(b))
		}
		if len(sentence) == 0 {
			continue
		}
		tag := sentence[0]
		attrs := map[string]string{}
		for _, word := range sentence[1:] {
			if strings.HasPrefix(word, "=") && strings.Contains(word[1:], "=") {
				kv := strings.SplitN(word[1:], "=", 2)
				if len(kv) == 2 {
					attrs[kv[0]] = kv[1]
				}
			}
		}
		switch tag {
		case "!re":
			items = append(items, attrs)
		case "!trap":
			errorsList = append(errorsList, attrs["message"])
		case "!fatal":
			return nil, &RouterOSError{attrs["message"]}
		case "!done":
			if len(errorsList) > 0 {
				return nil, &RouterOSError{strings.Join(errorsList, "; ")}
			}
			if len(attrs) > 0 && len(items) == 0 {
				items = append(items, attrs)
			}
			return items, nil
		}
	}
}

func (c *RouterOSClient) command(path string, params map[string]string) ([]map[string]string, error) {
	words := []string{path}
	for k, v := range params {
		words = append(words, fmt.Sprintf("=%s=%s", k, v))
	}
	c.writeSentence(words)
	return c.readResponse()
}

func (c *RouterOSClient) queryByComment(path string, comment string) ([]map[string]string, error) {
	c.writeSentence([]string{path, fmt.Sprintf("?comment=%s", comment)})
	return c.readResponse()
}

func (c *RouterOSClient) login() error {
	_, err := c.command("/login", map[string]string{"name": c.username, "password": c.password})
	return err
}
