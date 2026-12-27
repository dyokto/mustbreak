package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
)

// Signer signs JWTs as an issuer mustbreak plays (the hostile OP, the
// ID-JAG IdP).
type Signer struct {
	Key   crypto.Signer
	KeyID string
}

func NewSigner() *Signer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &Signer{Key: k, KeyID: Random(8)}
}

// NewES256Signer makes a P-256 key, the algorithm every WIMSE implementation
// has to support.
func NewES256Signer() *Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Signer{Key: k, KeyID: Random(8)}
}

// LoadSigner reads a PEM private key (PKCS#1, PKCS#8 or SEC 1).
func LoadSigner(path, kid string) (*Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	var key any
	switch blk.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(blk.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: unsupported key type %T", path, key)
	}
	switch k := s.(type) {
	case *rsa.PrivateKey:
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%s: only P-256 EC keys are supported", path)
		}
	default:
		return nil, fmt.Errorf("%s: unsupported key type %T", path, key)
	}
	return &Signer{Key: s, KeyID: kid}, nil
}

func (s *Signer) Alg() string {
	if _, ok := s.Key.(*ecdsa.PrivateKey); ok {
		return "ES256"
	}
	return "RS256"
}

// Sign builds a compact JWS. typ is the header typ ("" leaves it out).
func (s *Signer) Sign(typ string, claims map[string]any) (string, error) {
	h := map[string]any{"alg": s.Alg()}
	if s.KeyID != "" {
		h["kid"] = s.KeyID
	}
	if typ != "" {
		h["typ"] = typ
	}
	return s.SignHeader(h, claims)
}

// SignHeader signs with the header as given, which has to name s.Alg().
func (s *Signer) SignHeader(h, claims map[string]any) (string, error) {
	input := encodeSegment(h) + "." + encodeSegment(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := s.Key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return "", err
	}
	if k, ok := s.Key.(*ecdsa.PrivateKey); ok {
		sig, err = ecdsaRaw(sig, k)
		if err != nil {
			return "", err
		}
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ecdsaRaw turns an ASN.1 ECDSA signature into JWS's r||s form.
func ecdsaRaw(der []byte, k *ecdsa.PrivateKey) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, err
	}
	size := (k.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	sig.R.FillBytes(out[:size])
	sig.S.FillBytes(out[size:])
	return out, nil
}

// JWKS is the public half, as a JWK Set.
func (s *Signer) JWKS() map[string]any {
	jwk := map[string]any{"use": "sig", "alg": s.Alg()}
	if s.KeyID != "" {
		jwk["kid"] = s.KeyID
	}
	switch k := s.Key.Public().(type) {
	case *rsa.PublicKey:
		jwk["kty"] = "RSA"
		jwk["n"] = base64.RawURLEncoding.EncodeToString(k.N.Bytes())
		jwk["e"] = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())
	case *ecdsa.PublicKey:
		jwk["kty"] = "EC"
		jwk["crv"] = "P-256"
		raw, err := k.Bytes()
		if err != nil || len(raw) != 65 {
			break
		}
		jwk["x"] = base64.RawURLEncoding.EncodeToString(raw[1:33])
		jwk["y"] = base64.RawURLEncoding.EncodeToString(raw[33:])
	}
	return map[string]any{"keys": []any{jwk}}
}

func encodeSegment(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// JWT is a decoded, unverified token.
type JWT struct {
	Header map[string]any
	Claims map[string]any
	sig    string
}

// ParseUnverified splits and decodes a compact JWS without checking it.
func ParseUnverified(tok string) (*JWT, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	j := JWT{sig: parts[2]}
	for i, dst := range []*map[string]any{&j.Header, &j.Claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return nil, fmt.Errorf("segment %d: %w", i, err)
		}
		if err := json.Unmarshal(b, dst); err != nil {
			return nil, fmt.Errorf("segment %d: %w", i, err)
		}
	}
	return &j, nil
}

// Audiences reads aud as a list whether it is a string or an array.
func (j *JWT) Audiences() []string {
	switch v := j.Claims["aud"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, a := range v {
			if s, ok := a.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Unsigned re-encodes the token with alg "none" and an empty signature
// (RFC 7515 §A.5 / RFC 7519 §6), with or without the kid it had.
func (j *JWT) Unsigned(keepKid bool) string {
	h := copyMap(j.Header)
	if !keepKid {
		delete(h, "kid")
	}
	h["alg"] = "none"
	return encodeSegment(h) + "." + encodeSegment(j.Claims) + "."
}

// Altered sets one claim and keeps the signature, which no longer fits.
func (j *JWT) Altered(claim string, v any) string {
	c := copyMap(j.Claims)
	c[claim] = v
	return encodeSegment(j.Header) + "." + encodeSegment(c) + "." + j.sig
}

// HS256 re-signs the token with HMAC-SHA256 using secret as the key.
func (j *JWT) HS256(secret []byte) string {
	h := copyMap(j.Header)
	h["alg"] = "HS256"
	input := encodeSegment(h) + "." + encodeSegment(j.Claims)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// PublicKeyPEMs turns each key in a JWKS into the PEM encodings an
// algorithm-confusion attack would use as an HMAC secret: SPKI and, for RSA,
// PKCS#1, each with and without the trailing newline.
func PublicKeyPEMs(jwks map[string]any) [][]byte {
	keys, _ := jwks["keys"].([]any)
	var out [][]byte
	for _, raw := range keys {
		k, _ := raw.(map[string]any)
		pub := jwkPublic(k)
		if pub == nil {
			continue
		}
		var ders []struct {
			typ string
			der []byte
		}
		if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
			ders = append(ders, struct {
				typ string
				der []byte
			}{"PUBLIC KEY", der})
		}
		if r, ok := pub.(*rsa.PublicKey); ok {
			ders = append(ders, struct {
				typ string
				der []byte
			}{"RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(r)})
		}
		for _, d := range ders {
			p := pem.EncodeToMemory(&pem.Block{Type: d.typ, Bytes: d.der})
			out = append(out, p, []byte(strings.TrimSuffix(string(p), "\n")))
		}
	}
	return out
}

func jwkPublic(k map[string]any) crypto.PublicKey {
	b64 := func(name string) []byte {
		s, _ := k[name].(string)
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return nil
		}
		return b
	}
	switch k["kty"] {
	case "RSA":
		n, e := b64("n"), b64("e")
		if n == nil || e == nil {
			return nil
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	case "EC":
		x, y := b64("x"), b64("y")
		var c elliptic.Curve
		switch k["crv"] {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil
		}
		if x == nil || y == nil {
			return nil
		}
		size := (c.Params().BitSize + 7) / 8
		if len(x) > size || len(y) > size {
			return nil
		}
		raw := make([]byte, 1+2*size)
		raw[0] = 4
		copy(raw[1+size-len(x):1+size], x)
		copy(raw[1+2*size-len(y):], y)
		pub, err := ecdsa.ParseUncompressedPublicKey(c, raw)
		if err != nil {
			return nil
		}
		return pub
	}
	return nil
}

// VerifyJWK checks an ES256 or RS256 token against a JWK; fixtures use it.
func VerifyJWK(tok string, jwk map[string]any) (*JWT, error) {
	switch pub := jwkPublic(jwk).(type) {
	case *rsa.PublicKey:
		return VerifyRS256(tok, pub)
	case *ecdsa.PublicKey:
		j, err := ParseUnverified(tok)
		if err != nil {
			return nil, err
		}
		if j.Header["alg"] != "ES256" || pub.Curve != elliptic.P256() {
			return nil, fmt.Errorf("alg %v", j.Header["alg"])
		}
		dot := strings.LastIndex(tok, ".")
		sig, err := base64.RawURLEncoding.DecodeString(tok[dot+1:])
		if err != nil || len(sig) != 64 {
			return nil, errors.New("not an ES256 signature")
		}
		sum := sha256.Sum256([]byte(tok[:dot]))
		if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, errors.New("signature does not verify")
		}
		return j, nil
	}
	return nil, errors.New("unsupported JWK")
}

// VerifyRS256 checks a token against an RSA key; fixtures use it.
func VerifyRS256(tok string, pub *rsa.PublicKey) (*JWT, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	j, err := ParseUnverified(tok)
	if err != nil {
		return nil, err
	}
	if j.Header["alg"] != "RS256" {
		return nil, fmt.Errorf("alg %v", j.Header["alg"])
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, err
	}
	return j, nil
}
