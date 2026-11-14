package hapsigntool

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"strings"

	"github.com/ebfe/rc2"
)

// PKCS#12 object identifiers.
var (
	oidData            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidSignedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidFriendlyName    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidLocalKeyID      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
	oidCertBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidShroudedKeyBag  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidKeyBag          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidX509Certificate = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}

	oidPBEWithSHA1And3KeyTripleDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidPBEWithSHA1And2KeyTripleDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 4}
	oidPBEWithSHA1AndRC2_40        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}
	oidPBEWithSHA1AndRC2_128       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 5}
	oidPBES2                       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2                      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA1                = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA256              = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA384              = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACWithSHA512              = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAES128CBC                   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC                   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC                   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidSHA1                        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256                      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

type pfxPdu struct {
	Version  int
	AuthSafe contentInfo
	MacData  macData `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type macData struct {
	Mac        digestInfo
	MacSalt    []byte
	Iterations int `asn1:"optional,default:1"`
}

type digestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

type encryptedData struct {
	Version              int
	EncryptedContentInfo encryptedContentInfo
}

type encryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           []byte `asn1:"tag:0,optional"`
}

type encryptedPrivateKeyInfo struct {
	AlgorithmIdentifier pkix.AlgorithmIdentifier
	EncryptedData       []byte
}

type safeBag struct {
	Id         asn1.ObjectIdentifier
	Value      asn1.RawValue     `asn1:"tag:0,explicit"`
	Attributes []pkcs12Attribute `asn1:"set,optional"`
}

type pkcs12Attribute struct {
	Id    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

type certBag struct {
	Id   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

type pbeParams struct {
	Salt       []byte
	Iterations int
}

type pbes2Params struct {
	KeyDerivationFunc pkix.AlgorithmIdentifier
	EncryptionScheme  pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt           []byte
	IterationCount int
	KeyLength      int                      `asn1:"optional"`
	PRF            pkix.AlgorithmIdentifier `asn1:"optional"`
}

type rawKeyBag struct {
	alias      string
	localKeyID []byte
	encrypted  *encryptedPrivateKeyInfo
	plain      []byte // PKCS#8 PrivateKeyInfo
}

// KeyStore is a minimal PKCS#12 reader: it keeps encrypted key bags and
// decrypted certificate chains. Keys are decrypted on demand with the key
// password, matching hap-sign-tool's -keyPwd/-keystorePwd split.
type KeyStore struct {
	path     string
	rawKeys  map[string]*rawKeyBag
	certs    map[string][]*x509.Certificate // by friendly name
	byKeyID  map[string][]*x509.Certificate // by hex localKeyID
	Trusted  map[string][]*x509.Certificate
	ordered  []string
	password string
}

// OpenKeyStore parses a PKCS#12 file and verifies its MAC with storePwd.
func OpenKeyStore(path, storePwd string) (*KeyStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ks, err := parsePKCS12(data, storePwd)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	ks.path = path
	ks.password = storePwd
	return ks, nil
}

func (ks *KeyStore) Aliases() []string { return append([]string(nil), ks.ordered...) }

// Signer returns the private key for alias. keyPwd may be empty, in which case
// the store password is tried as well.
func (ks *KeyStore) Signer(alias, keyPwd string) (crypto.Signer, error) {
	bag, ok := ks.rawKeys[alias]
	if !ok {
		// Java keystores sometimes carry an empty or duplicated friendly name;
		// accept a case-insensitive match as a fallback.
		for name, candidate := range ks.rawKeys {
			if strings.EqualFold(name, alias) {
				bag, ok = candidate, true
				break
			}
		}
	}
	if !ok {
		return nil, fmt.Errorf("keystore %s: alias %q not found", ks.path, alias)
	}
	candidates := []string{keyPwd}
	if keyPwd != ks.password {
		candidates = append(candidates, ks.password)
	}
	var lastErr error
	for _, pwd := range candidates {
		var der []byte
		var err error
		if bag.encrypted != nil {
			der, err = decryptPBE(bag.encrypted.AlgorithmIdentifier, bag.encrypted.EncryptedData, pwd)
			if err != nil {
				lastErr = err
				continue
			}
		} else {
			der = bag.plain
		}
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			lastErr = err
			continue
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("alias %q: key type %T is not a signer", alias, key)
		}
		return signer, nil
	}
	if lastErr == nil {
		lastErr = errors.New("cannot decrypt key")
	}
	return nil, fmt.Errorf("alias %q: %w", alias, lastErr)
}

func (ks *KeyStore) Chain(alias string) []*x509.Certificate {
	if bag := ks.rawKeys[alias]; bag != nil && len(bag.localKeyID) > 0 {
		if chain := ks.byKeyID[fmt.Sprintf("%x", bag.localKeyID)]; len(chain) > 0 {
			return chain
		}
	}
	return ks.certs[alias]
}

func parsePKCS12(data []byte, password string) (*KeyStore, error) {
	var pfx pfxPdu
	rest, err := asn1.Unmarshal(data, &pfx)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after PFX")
	}
	if pfx.Version != 3 {
		return nil, fmt.Errorf("unsupported PFX version %d", pfx.Version)
	}
	if !pfx.AuthSafe.ContentType.Equal(oidData) {
		return nil, fmt.Errorf("unsupported authSafe type %s", pfx.AuthSafe.ContentType)
	}
	var authSafe []byte
	if _, err := asn1.Unmarshal(pfx.AuthSafe.Content.Bytes, &authSafe); err != nil {
		return nil, fmt.Errorf("decode authSafe: %w", err)
	}

	bmpPwd, err := bmpString(password)
	if err != nil {
		return nil, err
	}
	if pfx.MacData.Mac.Algorithm.Algorithm != nil {
		if err := verifyPKCS12MAC(&pfx.MacData, authSafe, bmpPwd); err != nil {
			return nil, err
		}
	}

	var authenticatedSafe []contentInfo
	if _, err := asn1.Unmarshal(authSafe, &authenticatedSafe); err != nil {
		return nil, fmt.Errorf("decode AuthenticatedSafe: %w", err)
	}

	ks := &KeyStore{
		rawKeys: map[string]*rawKeyBag{},
		certs:   map[string][]*x509.Certificate{},
		byKeyID: map[string][]*x509.Certificate{},
		Trusted: map[string][]*x509.Certificate{},
	}
	for _, ci := range authenticatedSafe {
		var contents []byte
		switch {
		case ci.ContentType.Equal(oidData):
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &contents); err != nil {
				return nil, fmt.Errorf("decode data content: %w", err)
			}
		case ci.ContentType.Equal(oidEncryptedData):
			var ed encryptedData
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err != nil {
				return nil, fmt.Errorf("decode encryptedData: %w", err)
			}
			contents, err = decryptPBE(ed.EncryptedContentInfo.ContentEncryptionAlgorithm,
				ed.EncryptedContentInfo.EncryptedContent, password)
			if err != nil {
				return nil, fmt.Errorf("decrypt safe contents: %w", err)
			}
		default:
			continue
		}
		var bags []safeBag
		if _, err := asn1.Unmarshal(contents, &bags); err != nil {
			return nil, fmt.Errorf("decode SafeContents: %w", err)
		}
		for i := range bags {
			if err := ks.addBag(&bags[i], password); err != nil {
				return nil, err
			}
		}
	}
	ks.buildChains()
	return ks, nil
}

func (ks *KeyStore) addBag(bag *safeBag, password string) error {
	alias, keyID := bagAttributes(bag.Attributes)
	switch {
	case bag.Id.Equal(oidCertBag):
		var cb certBag
		if _, err := asn1.Unmarshal(bag.Value.Bytes, &cb); err != nil {
			return fmt.Errorf("decode certBag: %w", err)
		}
		if !cb.Id.Equal(oidX509Certificate) {
			return nil
		}
		cert, err := x509.ParseCertificate(cb.Data)
		if err != nil {
			return fmt.Errorf("parse certificate: %w", err)
		}
		if alias != "" {
			ks.certs[alias] = append(ks.certs[alias], cert)
		}
		if len(keyID) > 0 {
			id := fmt.Sprintf("%x", keyID)
			ks.byKeyID[id] = append(ks.byKeyID[id], cert)
		}
		if alias == "" && len(keyID) == 0 {
			ks.Trusted[""] = append(ks.Trusted[""], cert)
		}
	case bag.Id.Equal(oidShroudedKeyBag):
		var epki encryptedPrivateKeyInfo
		if _, err := asn1.Unmarshal(bag.Value.Bytes, &epki); err != nil {
			return fmt.Errorf("decode shrouded key bag: %w", err)
		}
		if alias == "" {
			alias = fmt.Sprintf("key-%d", len(ks.rawKeys))
		}
		ks.rawKeys[alias] = &rawKeyBag{alias: alias, localKeyID: keyID, encrypted: &epki}
		ks.ordered = append(ks.ordered, alias)
	case bag.Id.Equal(oidKeyBag):
		var pki asn1.RawValue
		if _, err := asn1.Unmarshal(bag.Value.Bytes, &pki); err != nil {
			return fmt.Errorf("decode key bag: %w", err)
		}
		if alias == "" {
			alias = fmt.Sprintf("key-%d", len(ks.rawKeys))
		}
		ks.rawKeys[alias] = &rawKeyBag{alias: alias, localKeyID: keyID, plain: pki.FullBytes}
		ks.ordered = append(ks.ordered, alias)
	}
	return nil
}

func bagAttributes(attrs []pkcs12Attribute) (alias string, keyID []byte) {
	for _, attr := range attrs {
		switch {
		case attr.Id.Equal(oidFriendlyName):
			var s string
			if _, err := asn1.Unmarshal(attr.Value.Bytes, &s); err == nil {
				alias = s
			}
		case attr.Id.Equal(oidLocalKeyID):
			var id []byte
			if _, err := asn1.Unmarshal(attr.Value.Bytes, &id); err == nil {
				keyID = id
			}
		}
	}
	return alias, keyID
}

func (ks *KeyStore) buildChains() {
	for _, bag := range ks.rawKeys {
		var pool []*x509.Certificate
		if len(bag.localKeyID) > 0 {
			pool = ks.byKeyID[fmt.Sprintf("%x", bag.localKeyID)]
		}
		if len(pool) == 0 {
			pool = ks.certs[bag.alias]
		}
		if len(pool) == 0 {
			continue
		}
		// Pick leaf whose public key matches the key when possible; otherwise
		// keep file order.
		leaf := pool[0]
		var signer crypto.Signer
		// Decryption is intentionally not performed here; match by subject when
		// no public key is available.
		_ = signer
		chain := []*x509.Certificate{leaf}
		seen := map[string]bool{certKey(leaf): true}
		for len(chain) < 8 {
			last := chain[len(chain)-1]
			if bytes.Equal(last.RawIssuer, last.RawSubject) {
				break
			}
			var next *x509.Certificate
			for _, c := range pool {
				if !seen[certKey(c)] && bytes.Equal(last.RawIssuer, c.RawSubject) {
					next = c
					break
				}
			}
			if next == nil {
				break
			}
			seen[certKey(next)] = true
			chain = append(chain, next)
		}
		ks.certs[bag.alias] = chain
	}
}

func certKey(c *x509.Certificate) string { return string(c.Raw) }

func verifyPKCS12MAC(md *macData, message, password []byte) error {
	var h func() hash.Hash
	switch {
	case md.Mac.Algorithm.Algorithm.Equal(oidSHA1):
		h = sha1.New
	case md.Mac.Algorithm.Algorithm.Equal(oidSHA256):
		h = sha256.New
	default:
		return fmt.Errorf("unsupported PKCS#12 MAC algorithm %s", md.Mac.Algorithm.Algorithm)
	}
	key := pkcs12KDF(h, md.MacSalt, password, md.Iterations, 3, h().Size())
	mac := hmac.New(h, key)
	mac.Write(message)
	if !hmac.Equal(md.Mac.Digest, mac.Sum(nil)) {
		return errors.New("keystore password incorrect (MAC mismatch)")
	}
	return nil
}

func bmpString(s string) ([]byte, error) {
	out := make([]byte, 0, len(s)*2+2)
	for _, r := range s {
		if r > 0xffff {
			return nil, fmt.Errorf("password contains non-BMP rune %U", r)
		}
		out = append(out, byte(r>>8), byte(r))
	}
	return append(out, 0, 0), nil
}

// pkcs12KDF implements RFC 7292 appendix B.2.
func pkcs12KDF(h func() hash.Hash, salt, password []byte, iterations int, id byte, size int) []byte {
	u := h().Size()
	v := 64
	if u > 20 {
		v = 128
	}
	d := bytes.Repeat([]byte{id}, v)
	s := repeatTo(salt, v)
	p := repeatTo(password, v)
	i := append(append([]byte{}, s...), p...)
	c := (size + u - 1) / u
	a := make([]byte, c*u)
	one := big.NewInt(1)
	for n := 0; n < c; n++ {
		sum := h()
		sum.Write(d)
		sum.Write(i)
		ai := sum.Sum(nil)
		for j := 1; j < iterations; j++ {
			sum = h()
			sum.Write(ai)
			ai = sum.Sum(nil)
		}
		copy(a[n*u:], ai)
		if n == c-1 {
			break
		}
		b := repeatTo(ai, v)[:v]
		bbi := new(big.Int).SetBytes(b)
		for off := 0; off < len(i); off += v {
			block := new(big.Int).SetBytes(i[off : off+v])
			block.Add(block, bbi)
			block.Add(block, one)
			be := block.Bytes()
			if len(be) > v {
				be = be[len(be)-v:]
			}
			copy(i[off:off+v], make([]byte, v-len(be)))
			copy(i[off+v-len(be):off+v], be)
		}
	}
	return a[:size]
}

func repeatTo(pattern []byte, n int) []byte {
	if len(pattern) == 0 {
		return nil
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = pattern[i%len(pattern)]
	}
	return out
}

func decryptPBE(alg pkix.AlgorithmIdentifier, ciphertext []byte, password string) ([]byte, error) {
	switch {
	case alg.Algorithm.Equal(oidPBEWithSHA1And3KeyTripleDES),
		alg.Algorithm.Equal(oidPBEWithSHA1And2KeyTripleDES):
		var params pbeParams
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &params); err != nil {
			return nil, err
		}
		keyLen := 24
		if alg.Algorithm.Equal(oidPBEWithSHA1And2KeyTripleDES) {
			keyLen = 16
		}
		bmpPwd, err := bmpString(password)
		if err != nil {
			return nil, err
		}
		key := pkcs12KDF(sha1.New, params.Salt, bmpPwd, params.Iterations, 1, keyLen)
		if keyLen == 16 {
			key = append(key, key[:8]...)
		}
		iv := pkcs12KDF(sha1.New, params.Salt, bmpPwd, params.Iterations, 2, 8)
		block, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, err
		}
		return cbcDecrypt(block, iv, ciphertext)
	case alg.Algorithm.Equal(oidPBEWithSHA1AndRC2_40),
		alg.Algorithm.Equal(oidPBEWithSHA1AndRC2_128):
		var params pbeParams
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &params); err != nil {
			return nil, err
		}
		keyLen, effective := 5, 40
		if alg.Algorithm.Equal(oidPBEWithSHA1AndRC2_128) {
			keyLen, effective = 16, 128
		}
		bmpPwd, err := bmpString(password)
		if err != nil {
			return nil, err
		}
		key := pkcs12KDF(sha1.New, params.Salt, bmpPwd, params.Iterations, 1, keyLen)
		iv := pkcs12KDF(sha1.New, params.Salt, bmpPwd, params.Iterations, 2, 8)
		block, err := rc2.NewCipherReducedStrength(key, uint(effective))
		if err != nil {
			return nil, err
		}
		return cbcDecrypt(block, iv, ciphertext)
	case alg.Algorithm.Equal(oidPBES2):
		return decryptPBES2(alg, ciphertext, password)
	default:
		return nil, fmt.Errorf("unsupported PBE algorithm %s", alg.Algorithm)
	}
}

func decryptPBES2(alg pkix.AlgorithmIdentifier, ciphertext []byte, password string) ([]byte, error) {
	var params pbes2Params
	if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &params); err != nil {
		return nil, err
	}
	if !params.KeyDerivationFunc.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("unsupported PBES2 KDF %s", params.KeyDerivationFunc.Algorithm)
	}
	var kdf pbkdf2Params
	if _, err := asn1.Unmarshal(params.KeyDerivationFunc.Parameters.FullBytes, &kdf); err != nil {
		return nil, err
	}
	prf := sha1.New
	if len(kdf.PRF.Algorithm) > 0 {
		switch {
		case kdf.PRF.Algorithm.Equal(oidHMACWithSHA1):
			prf = sha1.New
		case kdf.PRF.Algorithm.Equal(oidHMACWithSHA256):
			prf = sha256.New
		default:
			return nil, fmt.Errorf("unsupported PBKDF2 PRF %s", kdf.PRF.Algorithm)
		}
	}
	var keyLen int
	var block cipher.Block
	var iv []byte
	switch {
	case params.EncryptionScheme.Algorithm.Equal(oidAES128CBC):
		keyLen = 16
	case params.EncryptionScheme.Algorithm.Equal(oidAES192CBC):
		keyLen = 24
	case params.EncryptionScheme.Algorithm.Equal(oidAES256CBC):
		keyLen = 32
	default:
		return nil, fmt.Errorf("unsupported PBES2 cipher %s", params.EncryptionScheme.Algorithm)
	}
	var ivParams []byte
	if _, err := asn1.Unmarshal(params.EncryptionScheme.Parameters.FullBytes, &ivParams); err != nil {
		return nil, err
	}
	iv = ivParams
	if kdf.KeyLength > 0 {
		keyLen = kdf.KeyLength
	}
	key, err := pbkdf2.Key(prf, password, kdf.Salt, kdf.IterationCount, keyLen)
	if err != nil {
		return nil, err
	}
	block, err = aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cbcDecrypt(block, iv, ciphertext)
}

func cbcDecrypt(block cipher.Block, iv, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%block.BlockSize() != 0 {
		return nil, errors.New("invalid ciphertext length")
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > block.BlockSize() || pad > len(out) {
		return nil, errors.New("invalid padding")
	}
	for _, b := range out[len(out)-pad:] {
		if int(b) != pad {
			return nil, errors.New("invalid padding")
		}
	}
	return out[:len(out)-pad], nil
}

// randomBytes is used for generated salts and keys.
