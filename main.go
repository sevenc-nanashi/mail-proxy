package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	smtpserver "github.com/emersion/go-smtp"
)

type config struct {
	ListenAddr string

	GmailHost string
	GmailPort string
	GmailUser string
	GmailPass string

	RelayFrom string

	ProxyUser string
	ProxyPass string

	MaxMessageBytes int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	VerboseLog      bool
	TLSInsecureSkip bool
	TLSCAFile       string
}

func loadConfig() (config, error) {
	cfg := config{
		ListenAddr:      getenvDefault("LISTEN_ADDR", ":2525"),
		GmailHost:       getenvDefault("GMAIL_HOST", "smtp.gmail.com"),
		GmailPort:       getenvDefault("GMAIL_PORT", "587"),
		GmailUser:       strings.TrimSpace(os.Getenv("GMAIL_USER")),
		GmailPass:       strings.TrimSpace(os.Getenv("GMAIL_PASS")),
		RelayFrom:       strings.TrimSpace(os.Getenv("RELAY_FROM")),
		ProxyUser:       strings.TrimSpace(os.Getenv("PROXY_USER")),
		ProxyPass:       strings.TrimSpace(os.Getenv("PROXY_PASS")),
		MaxMessageBytes: getenvInt("MAX_MESSAGE_BYTES", 10*1024*1024),
		ReadTimeout:     getenvDuration("READ_TIMEOUT", 30*time.Second),
		WriteTimeout:    getenvDuration("WRITE_TIMEOUT", 30*time.Second),
		VerboseLog:      getenvBool("VERBOSE_LOG", false),
		TLSInsecureSkip: getenvBool("TLS_INSECURE_SKIP_VERIFY", false),
		TLSCAFile:       strings.TrimSpace(os.Getenv("TLS_CA_FILE")),
	}

	if cfg.GmailUser == "" || cfg.GmailPass == "" {
		return cfg, errors.New("GMAIL_USER and GMAIL_PASS are required")
	}

	return cfg, nil
}

func getenvDefault(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func getenvInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getenvDuration(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getenvBool(key string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	switch strings.ToLower(value) {
	case "1", "true", "yes", "y", "on":
		return true
	case "0", "false", "no", "n", "off":
		return false
	default:
		return fallback
	}
}

type backend struct {
	cfg config
}

func (b *backend) NewSession(c *smtpserver.Conn) (smtpserver.Session, error) {
	if b.cfg.VerboseLog {
		remote := "unknown"
		if c != nil && c.Conn() != nil {
			remote = c.Conn().RemoteAddr().String()
		}
		log.Printf("session start remote=%s", remote)
	}
	return &session{
		cfg:           b.cfg,
		authenticated: b.cfg.ProxyUser == "",
	}, nil
}

type session struct {
	cfg           config
	authenticated bool
	from          string
	to            []string
}

func (s *session) AuthMechanisms() []string {
	if s.cfg.ProxyUser == "" {
		return nil
	}
	return []string{sasl.Plain, sasl.Login}
}

func (s *session) Auth(mech string) (sasl.Server, error) {
	if s.cfg.ProxyUser == "" {
		return nil, smtpserver.ErrAuthUnsupported
	}
	authFn := func(username, password string) error {
		if username != s.cfg.ProxyUser || password != s.cfg.ProxyPass {
			if s.cfg.VerboseLog {
				log.Printf("auth failed user=%s", username)
			}
			return smtpserver.ErrAuthFailed
		}
		s.authenticated = true
		if s.cfg.VerboseLog {
			log.Printf("auth ok user=%s", username)
		}
		return nil
	}
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			return authFn(username, password)
		}), nil
	case sasl.Login:
		return sasl.NewLoginServer(authFn), nil
	default:
		return nil, smtpserver.ErrAuthUnknownMechanism
	}
}

func (s *session) Mail(from string, opts *smtpserver.MailOptions) error {
	if s.cfg.ProxyUser != "" && !s.authenticated {
		return smtpserver.ErrAuthRequired
	}
	s.from = from
	s.to = nil
	if s.cfg.VerboseLog {
		log.Printf("mail from=%s", from)
	}
	return nil
}

func (s *session) Rcpt(to string, opts *smtpserver.RcptOptions) error {
	if s.cfg.ProxyUser != "" && !s.authenticated {
		return smtpserver.ErrAuthRequired
	}
	s.to = append(s.to, to)
	if s.cfg.VerboseLog {
		log.Printf("rcpt to=%s", to)
	}
	return nil
}

func (s *session) Data(r io.Reader) error {
	if s.cfg.ProxyUser != "" && !s.authenticated {
		return smtpserver.ErrAuthRequired
	}

	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if s.cfg.VerboseLog {
		log.Printf("data bytes=%d", len(data))
	}

	from := s.from
	if s.cfg.RelayFrom != "" {
		from = s.cfg.RelayFrom
	}

	if err := relayMessage(s.cfg, from, s.to, data); err != nil {
		logRelayError(s.cfg, "relay", err)
		return err
	}
	return nil
}

func (s *session) Reset() {
	s.from = ""
	s.to = nil
	if s.cfg.VerboseLog {
		log.Printf("session reset")
	}
}

func (s *session) Logout() error {
	if s.cfg.VerboseLog {
		log.Printf("session logout")
	}
	return nil
}

func relayMessage(cfg config, from string, to []string, data []byte) error {
	if len(to) == 0 {
		return errors.New("no recipients")
	}

	addr := net.JoinHostPort(cfg.GmailHost, cfg.GmailPort)
	if cfg.VerboseLog {
		log.Printf("relay connect addr=%s from=%s rcpt=%d", addr, from, len(to))
	}
	client, err := smtp.Dial(addr)
	if err != nil {
		logRelayError(cfg, "dial", err)
		return err
	}
	defer client.Close()

	host := cfg.GmailHost
	if ok, _ := client.Extension("STARTTLS"); ok {
		rootCAs, err := loadTLSRoots(cfg)
		if err != nil {
			logRelayError(cfg, "tls roots", err)
			return err
		}
		tlsConfig := &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
		}
		if cfg.TLSInsecureSkip {
			tlsConfig.InsecureSkipVerify = true
			log.Printf("relay warning: TLS_INSECURE_SKIP_VERIFY enabled")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			logRelayError(cfg, "starttls", err)
			return err
		}
		if cfg.VerboseLog {
			log.Printf("relay starttls ok")
		}
	}

	if ok, _ := client.Extension("AUTH"); ok {
		auth := smtp.PlainAuth("", cfg.GmailUser, cfg.GmailPass, host)
		if err := client.Auth(auth); err != nil {
			logRelayError(cfg, "auth", err)
			return err
		}
		if cfg.VerboseLog {
			log.Printf("relay auth ok")
		}
	}

	if err := client.Mail(from); err != nil {
		logRelayError(cfg, "mail from", err)
		return err
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			logRelayError(cfg, "rcpt to", err)
			return err
		}
	}

	writer, err := client.Data()
	if err != nil {
		logRelayError(cfg, "data start", err)
		return err
	}
	if _, err := writer.Write(data); err != nil {
		_ = writer.Close()
		logRelayError(cfg, "data write", err)
		return err
	}
	if err := writer.Close(); err != nil {
		logRelayError(cfg, "data close", err)
		return err
	}

	if cfg.VerboseLog {
		log.Printf("relay done bytes=%d", len(data))
	}
	if err := client.Quit(); err != nil {
		logRelayError(cfg, "quit", err)
		return err
	}
	return nil
}

func logRelayError(cfg config, stage string, err error) {
	if err == nil {
		return
	}
	if tpErr := new(textproto.Error); errors.As(err, &tpErr) {
		log.Printf("relay error stage=%s code=%d msg=%s", stage, tpErr.Code, strings.TrimSpace(tpErr.Msg))
		return
	}
	if cfg.VerboseLog {
		log.Printf("relay error stage=%s err=%T %v", stage, err, err)
		return
	}
	log.Printf("relay error stage=%s err=%v", stage, err)
}

func loadTLSRoots(cfg config) (*x509.CertPool, error) {
	if cfg.TLSCAFile == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pemData, err := os.ReadFile(cfg.TLSCAFile)
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, errors.New("failed to parse TLS_CA_FILE PEM data")
	}
	return pool, nil
}

func main() {
	configFile := flag.String("config-file", "", "path to dotenv-style config file")
	flag.Parse()

	if *configFile != "" {
		if err := loadEnvFile(*configFile); err != nil {
			log.Fatalf("config file error: %v", err)
		}
	}

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	be := &backend{cfg: cfg}
	server := smtpserver.NewServer(be)
	server.Addr = cfg.ListenAddr
	server.Domain = "gmail-proxyd"
	server.MaxMessageBytes = int64(cfg.MaxMessageBytes)
	server.ReadTimeout = cfg.ReadTimeout
	server.WriteTimeout = cfg.WriteTimeout
	server.AllowInsecureAuth = true

	log.Printf("smtp proxy listening on %s", server.Addr)
	if cfg.ProxyUser != "" {
		log.Printf("incoming auth enabled for user %s", cfg.ProxyUser)
	}

	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func loadEnvFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" {
			continue
		}
		value = strings.Trim(value, `"'`)
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return nil
}
