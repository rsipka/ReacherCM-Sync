package portal

import (
	"context"
	_ "embed"
	"html/template"
	"strings"
)

//go:embed email/account_link.html
var accountLinkEmailHTML string

var accountLinkEmailTemplate = template.Must(template.New("account-email").Parse(accountLinkEmailHTML))

type accountLinkEmail struct {
	Subject    string
	Action     string
	Intro      string
	URL        string
	BackupCode string
}

func (c SMTPConfig) sendAccountLink(ctx context.Context, recipient string, email accountLinkEmail) error {
	paragraphs := []string{email.Intro, email.URL}
	if email.BackupCode != "" {
		paragraphs = append(paragraphs, "If the link does not open, paste this backup code in your account profile:", email.BackupCode)
	}
	paragraphs = append(paragraphs, "If you did not expect this email, you can ignore it.")

	var html strings.Builder
	if err := accountLinkEmailTemplate.Execute(&html, email); err != nil {
		return err
	}
	return c.deliverMessage(ctx, recipient, smtpMessage{
		subject: email.Subject, text: strings.Join(paragraphs, "\r\n\r\n"), html: html.String(),
	})
}
