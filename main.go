package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

type session struct {
	UserID           string
	CredentialID     string
	PendingChallenge string
	PendingOp        string // "create" | "get"
}

type store struct {
	mu       sync.Mutex
	sessions map[string]*session
	tokens   map[string]humanToken
}

type humanToken struct {
	SessionID string
	ExpiresAt time.Time
}

func newStore() *store {
	return &store{
		sessions: map[string]*session{},
		tokens:   map[string]humanToken{},
	}
}

func (s *store) getOrCreateByID(id string) (string, *session) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if id != "" {
		if existing, ok := s.sessions[id]; ok {
			return id, existing
		}
	}

	sid := randString(24)
	sess := &session{UserID: randString(16)}
	s.sessions[sid] = sess
	return sid, sess
}

func randString(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return b64.EncodeToString(buf)
}

func (s *store) issueHumanToken(sessionID string, ttl time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	token := randString(24)
	s.tokens[token] = humanToken{
		SessionID: sessionID,
		ExpiresAt: time.Now().Add(ttl),
	}
	return token
}

func (s *store) consumeHumanToken(sessionID, token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	tk, ok := s.tokens[token]
	if !ok {
		return false
	}
	delete(s.tokens, token)
	if tk.SessionID != sessionID {
		return false
	}
	if time.Now().After(tk.ExpiresAt) {
		return false
	}
	return true
}

type registerBeginResponse struct {
	Challenge              string `json:"challenge"`
	RP                     rp     `json:"rp"`
	User                   user   `json:"user"`
	PubKeyCredParams       []alg  `json:"pubKeyCredParams"`
	Timeout                int    `json:"timeout"`
	Attestation            string `json:"attestation"`
	AuthenticatorSelection sel    `json:"authenticatorSelection"`
}

type rp struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

type user struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

type alg struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

type sel struct {
	AuthenticatorAttachment string `json:"authenticatorAttachment"`
	ResidentKey             string `json:"residentKey"`
	UserVerification        string `json:"userVerification"`
	RequireResidentKey      bool   `json:"requireResidentKey"`
}

type loginBeginResponse struct {
	Challenge        string           `json:"challenge"`
	Timeout          int              `json:"timeout"`
	UserVerification string           `json:"userVerification"`
	AllowCredentials []allowCredEntry `json:"allowCredentials"`
}

type allowCredEntry struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type humanBeginResponse struct {
	SessionID       string                 `json:"sessionId"`
	Mode            string                 `json:"mode"`
	CreationOptions *registerBeginResponse `json:"creationOptions,omitempty"`
	RequestOptions  *loginBeginResponse    `json:"requestOptions,omitempty"`
}

type credentialRequest struct {
	ID       string             `json:"id"`
	RawID    string             `json:"rawId"`
	Type     string             `json:"type"`
	Response credentialResponse `json:"response"`
}

type credentialResponse struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AttestationObject string `json:"attestationObject,omitempty"`
	AuthenticatorData string `json:"authenticatorData,omitempty"`
	Signature         string `json:"signature,omitempty"`
	UserHandle        string `json:"userHandle,omitempty"`
}

type humanFinishRequest struct {
	Mode       string            `json:"mode"`
	Credential credentialRequest `json:"credential"`
}

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func main() {
	st := newStore()

	beginHandler := withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		sid, sess := st.getOrCreateByID(r.Header.Get("X-Session-ID"))
		challenge := randString(32)
		sess.PendingChallenge = challenge

		rpID := rpIDFromOriginOrHost(r)

		if sess.CredentialID == "" {
			sess.PendingOp = "create"
			writeJSON(w, humanBeginResponse{
				SessionID: sid,
				Mode:      "register",
				CreationOptions: &registerBeginResponse{
					Challenge: challenge,
					RP:        rp{Name: "TouchID CAPTCHA Demo", ID: rpID},
					User: user{
						ID:          sess.UserID,
						Name:        "anonymous-user",
						DisplayName: "Anonymous Device",
					},
					PubKeyCredParams: []alg{{Type: "public-key", Alg: -7}, {Type: "public-key", Alg: -257}},
					Timeout:          60000,
					Attestation:      "none",
					AuthenticatorSelection: sel{
						AuthenticatorAttachment: "platform",
						ResidentKey:             "discouraged",
						UserVerification:        "required",
						RequireResidentKey:      false,
					},
				},
			})
			return
		}

		sess.PendingOp = "get"
		writeJSON(w, humanBeginResponse{
			SessionID: sid,
			Mode:      "verify",
			RequestOptions: &loginBeginResponse{
				Challenge:        challenge,
				Timeout:          60000,
				UserVerification: "required",
				AllowCredentials: []allowCredEntry{{Type: "public-key", ID: sess.CredentialID}},
			},
		})
	})
	http.HandleFunc("/api/human/begin", beginHandler)
	http.HandleFunc("/api/human/begin/", beginHandler)

	finishHandler := withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		sid := r.Header.Get("X-Session-ID")
		if sid == "" {
			http.Error(w, "missing session id", http.StatusBadRequest)
			return
		}
		_, sess := st.getOrCreateByID(sid)

		var req humanFinishRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		if req.Mode == "" || req.Credential.ID == "" {
			http.Error(w, "missing mode or credential", http.StatusBadRequest)
			return
		}
		if req.Mode != sess.PendingOp {
			http.Error(w, "operation mismatch", http.StatusBadRequest)
			return
		}

		cd, err := parseClientData(req.Credential.Response.ClientDataJSON)
		if err != nil {
			http.Error(w, "invalid clientDataJSON", http.StatusBadRequest)
			return
		}
		if cd.Challenge != sess.PendingChallenge {
			http.Error(w, "challenge mismatch", http.StatusBadRequest)
			return
		}
		if cd.Origin != expectedOrigin(r) {
			http.Error(w, "origin mismatch", http.StatusBadRequest)
			return
		}

		switch req.Mode {
		case "create":
			if cd.Type != "webauthn.create" {
				http.Error(w, "unexpected type", http.StatusBadRequest)
				return
			}
			sess.CredentialID = req.Credential.ID
			sess.PendingOp = ""
			sess.PendingChallenge = ""
			humanToken := st.issueHumanToken(sid, 2*time.Minute)
			writeJSON(w, map[string]any{
				"ok":           true,
				"sessionId":    sid,
				"human":        true,
				"newDevice":    true,
				"credentialId": req.Credential.ID,
				"note":         "First-time setup completed anonymously",
				"humanToken":   humanToken,
				"tokenTTLsec":  120,
			})
		case "get":
			if cd.Type != "webauthn.get" {
				http.Error(w, "unexpected type", http.StatusBadRequest)
				return
			}
			if req.Credential.ID != sess.CredentialID {
				http.Error(w, "credential id mismatch", http.StatusBadRequest)
				return
			}
			sess.PendingOp = ""
			sess.PendingChallenge = ""
			humanToken := st.issueHumanToken(sid, 2*time.Minute)
			writeJSON(w, map[string]any{
				"ok":           true,
				"sessionId":    sid,
				"human":        true,
				"newDevice":    false,
				"credentialId": req.Credential.ID,
				"note":         "Human verification successful",
				"humanToken":   humanToken,
				"tokenTTLsec":  120,
			})
		default:
			http.Error(w, "unknown mode", http.StatusBadRequest)
		}
	})
	http.HandleFunc("/api/human/finish", finishHandler)
	http.HandleFunc("/api/human/finish/", finishHandler)

	protectedDemoHandler := withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		sid := r.Header.Get("X-Session-ID")
		if sid == "" {
			http.Error(w, "missing session id", http.StatusBadRequest)
			return
		}
		token := r.Header.Get("X-Human-Token")
		if token == "" {
			http.Error(w, "missing human token", http.StatusBadRequest)
			return
		}
		if !st.consumeHumanToken(sid, token) {
			http.Error(w, "invalid or expired human token", http.StatusUnauthorized)
			return
		}

		writeJSON(w, map[string]any{
			"ok":      true,
			"allowed": true,
			"note":    "Protected action allowed with one-time human token",
		})
	})
	http.HandleFunc("/api/protected/demo", protectedDemoHandler)
	http.HandleFunc("/api/protected/demo/", protectedDemoHandler)

	http.Handle("/", http.FileServer(http.Dir("web")))

	log.Println("listening on http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func withCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s origin=%q", r.Method, r.URL.Path, r.Header.Get("Origin"))
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Session-ID, X-Human-Token")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func rpIDFromOriginOrHost(r *http.Request) string {
	origin := r.Header.Get("Origin")
	if origin != "" {
		u, err := url.Parse(origin)
		if err == nil {
			return hostOnly(u.Host)
		}
	}
	return hostOnly(r.Host)
}

func expectedOrigin(r *http.Request) string {
	origin := r.Header.Get("Origin")
	if origin != "" {
		return origin
	}
	return requestOrigin(r)
}

func hostOnly(host string) string {
	for i := 0; i < len(host); i++ {
		if host[i] == ':' {
			return host[:i]
		}
	}
	return host
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func parseClientData(clientDataJSON string) (*clientData, error) {
	raw, err := b64.DecodeString(clientDataJSON)
	if err != nil {
		return nil, err
	}
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return nil, err
	}
	return &cd, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
