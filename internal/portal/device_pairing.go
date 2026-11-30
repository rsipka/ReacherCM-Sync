package portal

import (
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"strings"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) beginPairing(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	if !p.allowAttempt(r, "pair:"+account.Username) {
		localizedError(w, r, "Too many pairing attempts. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	id, secret, err := p.store.BeginDevicePairing(r.Context(), account.ID, p.cookie(r, "session"))
	if errors.Is(err, store.ErrSession) {
		redirect(w, r, "/sign-in")
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	code := "reachercm-pair1:" + p.publicURL.Scheme + "://" + p.publicURL.Host + "#" + secret
	png, err := qrcode.Encode(code, qrcode.Medium, 300)
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Security-Policy", strings.Replace(pagePolicy, "img-src 'self'", "img-src 'self' data:", 1))
	p.render(w, r, http.StatusOK, page{Title: "Pair a phone or tablet", View: "device-pair",
		Session: account.Username, Pair: store.DevicePairing{ID: id}, PairCode: code,
		PairQR: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))})
}

func (p *Portal) viewPairing(w http.ResponseWriter, r *http.Request, account store.Account) {
	pair, err := p.store.DevicePairing(r.Context(), account.ID, r.PathValue("id"))
	if errors.Is(err, store.ErrGrant) {
		p.render(w, r, http.StatusGone, page{Title: "Pair a phone or tablet", View: "device-pair",
			Session: account.Username, Error: "This pairing has expired or already completed."})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	p.render(w, r, http.StatusOK, page{Title: "Pair a phone or tablet", View: "device-pair",
		Session: account.Username, Pair: pair})
}

func (p *Portal) decidePairing(w http.ResponseWriter, r *http.Request, account store.Account) {
	if !p.parseForm(w, r) {
		return
	}
	decision := r.PostForm.Get("decision")
	if decision != "approve" && decision != "cancel" {
		localizedError(w, r, "Invalid pairing decision.", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	err := p.store.DecideDevicePairing(r.Context(), account.ID, id, r.PostForm.Get("code"), decision == "approve")
	if errors.Is(err, store.ErrGrant) {
		localizedError(w, r, "This pairing is no longer available.", http.StatusGone)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	if decision == "cancel" {
		redirect(w, r, "/devices/add")
		return
	}
	redirect(w, r, "/devices/add/pair/"+id)
}

func (p *Portal) mobilePairing(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if r.ParseForm() != nil || r.Header.Get("Authorization") != "" {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_pairing_request"})
		return
	}
	secret, proof := r.PostForm.Get("secret"), r.PostForm.Get("proof")
	if !store.ValidToken(secret) || !store.ValidToken(proof) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_pairing_request"})
		return
	}
	if r.PathValue("step") == "claim" {
		label, platform := strings.TrimSpace(r.PostForm.Get("device_name")), r.PostForm.Get("platform")
		if !validLabel(label) || (platform != "iOS" && platform != "Android") {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_device"})
			return
		}
		if !p.pairingClaimAttempts.allow(p.clientAddress(r), "") {
			w.Header().Set("Retry-After", "60")
			jsonResponse(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_requests"})
			return
		}
		code, err := p.store.ClaimDevicePairing(r.Context(), secret, proof, label, platform)
		if err != nil {
			pairingError(w, err)
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"code": code})
		return
	}
	if r.PathValue("step") != "redeem" {
		http.NotFound(w, r)
		return
	}
	if !p.allowMobileRedemption(w, r) {
		return
	}
	defer func() { <-p.mobileRedeemSlots }()
	tokens, err := p.store.RedeemDevicePairing(r.Context(), secret, proof)
	if err != nil {
		pairingError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, tokens)
}

func (p *Portal) allowMobileRedemption(w http.ResponseWriter, r *http.Request) bool {
	if !p.mobileRedeemAttempts.allow(p.clientAddress(r), "") {
		w.Header().Set("Retry-After", "60")
		jsonResponse(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_requests"})
		return false
	}
	select {
	case p.mobileRedeemSlots <- struct{}{}:
		return true
	default:
		// Mobile clients already retry pending polls after a short delay.
		pairingError(w, store.ErrPairingPending)
		return false
	}
}

func pairingError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrPairingPending):
		w.Header().Set("Retry-After", "3")
		jsonResponse(w, http.StatusAccepted, map[string]string{"status": "pending"})
	case errors.Is(err, store.ErrGrant):
		jsonResponse(w, http.StatusGone, map[string]string{"error": "pairing_unavailable"})
	default:
		fail(w, err)
	}
}
