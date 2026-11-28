package portal

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

type SMTPConfig struct {
	Enabled  bool
	Host     string
	Port     int
	TLS      string
	From     string
	Username string
	Password string
}

func (c SMTPConfig) validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("Enter an SMTP port from 1 to 65535.")
	}
	if c.TLS != "starttls" && c.TLS != "implicit" {
		return errors.New("Choose STARTTLS or implicit TLS for SMTP.")
	}
	if (c.Enabled || c.Host != "") && len(c.Host) <= 253 && net.ParseIP(c.Host) == nil {
		for _, label := range strings.Split(strings.TrimSuffix(c.Host, "."), ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
				strings.IndexFunc(label, func(r rune) bool {
					return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-')
				}) >= 0 {
				return errors.New("Enter an SMTP host name or IP address.")
			}
		}
	}
	if len(c.Host) > 253 {
		return errors.New("Enter an SMTP host name or IP address.")
	}
	if (c.Enabled || c.From != "") && !smtpMailbox(c.From) {
		return errors.New("Enter a valid SMTP sender email address.")
	}
	if len(c.Username) > 254 || len(c.Password) > 2048 || strings.ContainsAny(c.Username+c.Password, "\x00\r\n") {
		return errors.New("Invalid SMTP credentials.")
	}
	if c.Enabled && c.Username != "" && c.Password == "" {
		return errors.New("Enter the SMTP password for this host, port, and username, or clear the username for an unauthenticated relay.")
	}
	if c.Enabled && c.Username == "" && c.Password != "" {
		return errors.New("Enter the SMTP username, or clear the password for an unauthenticated relay.")
	}
	return nil
}

func smtpMailbox(raw string) bool {
	address, err := mail.ParseAddress(raw)
	return err == nil && address.Address == raw && len(raw) <= 254 &&
		strings.IndexFunc(raw, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

func (c SMTPConfig) sendTest(ctx context.Context, recipient string) error {
	if !c.Enabled {
		return errors.New("Enable SMTP and save before sending a test email.")
	}
	if err := c.validate(); err != nil {
		return err
	}
	if !smtpMailbox(recipient) {
		return errors.New("Add a valid email address in Account to receive a test email.")
	}
	if err := c.deliver(ctx, recipient, "Reacher CM Sync test email",
		"Reacher CM Sync sent this message to verify the server's SMTP settings."); err != nil {
		return errors.New("The SMTP server did not accept the test email. Check its address, TLS mode, sender, and credentials.")
	}
	return nil
}

func (c SMTPConfig) deliver(ctx context.Context, recipient, subject, body string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	tlsConfig := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	var transport net.Conn = conn
	if c.TLS == "implicit" {
		transport = tls.Client(conn, tlsConfig)
	}
	client, err := smtp.NewClient(transport, c.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if c.TLS == "starttls" {
		if err := client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	if c.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return err
		}
	}
	if err := client.Mail(c.From); err != nil {
		return err
	}
	if err := client.Rcpt(recipient); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "From: %s\r\nTo: %s\r\nSubject: %s\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"+
		"%s\r\n", c.From, recipient, subject, body); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	// DATA was accepted. A dropped connection after that does not undo acceptance.
	_ = client.Quit()
	return nil
}
