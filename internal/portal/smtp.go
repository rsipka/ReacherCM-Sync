package portal

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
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

	mailDelivery func(context.Context, string, []byte) error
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
		return errors.New("Verify your email address in Account to receive a test email.")
	}
	if err := c.deliver(ctx, recipient, "Reacher CM Sync test email",
		"Reacher CM Sync sent this message to verify the server's SMTP settings."); err != nil {
		return errors.New("The SMTP server did not accept the test email. Check its address, TLS mode, sender, and credentials.")
	}
	return nil
}

func (c SMTPConfig) deliver(ctx context.Context, recipient, subject, body string) error {
	return c.deliverMessage(ctx, recipient, smtpMessage{subject: subject, text: body})
}

type smtpMessage struct {
	subject, text, html string
}

func (m smtpMessage) write(w io.Writer, from, recipient string) error {
	if _, err := fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n",
		from, recipient, mime.QEncoding.Encode("UTF-8", m.subject)); err != nil {
		return err
	}
	if m.html == "" {
		if _, err := io.WriteString(w, "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"); err != nil {
			return err
		}
		return writeSMTPText(w, m.text)
	}

	parts := multipart.NewWriter(w)
	contentType := mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": parts.Boundary()})
	if _, err := fmt.Fprintf(w, "Content-Type: %s\r\n\r\n", contentType); err != nil {
		return err
	}
	for _, part := range []struct{ mediaType, body string }{
		{"text/plain", m.text}, {"text/html", m.html},
	} {
		writer, err := parts.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.mediaType + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return err
		}
		if err := writeSMTPText(writer, part.body); err != nil {
			return err
		}
	}
	return parts.Close()
}

func writeSMTPText(w io.Writer, body string) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(qp, body); err != nil {
		return err
	}
	return qp.Close()
}

func (c SMTPConfig) deliverMessage(ctx context.Context, recipient string, message smtpMessage) error {
	var wire bytes.Buffer
	if err := message.write(&wire, c.From, recipient); err != nil {
		return err
	}
	if c.mailDelivery != nil {
		return c.mailDelivery(ctx, recipient, wire.Bytes())
	}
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
	if _, err := wire.WriteTo(writer); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	// DATA was accepted. A dropped connection after that does not undo acceptance.
	_ = client.Quit()
	return nil
}
