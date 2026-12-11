package tlscap

import (
	"bytes"
	"crypto"
	"crypto/sha1" //nolint:gosec // RFC 6960 CertID supports SHA-1 issuer hashes
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"hash"
	"math/big"
	"time"
)

const maxOCSPStapleBytes = 16 << 10

var (
	oidExtTLSFeature       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	oidOCSPBasicResponse   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidHashSHA1            = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidHashSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidHashSHA384          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidHashSHA512          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidSigSHA1WithRSA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSigSHA256WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSigSHA384WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSigSHA512WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidSigECDSAWithSHA1    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidSigECDSAWithSHA256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSigECDSAWithSHA384  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidSigECDSAWithSHA512  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidSigPureEd25519      = asn1.ObjectIdentifier{1, 3, 101, 112}
)

// hasMustStapleExtension checks RFC 7633 TLS Feature (1.3.6.1.5.5.7.1.24)
// for status_request (5).
func hasMustStapleExtension(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidExtTLSFeature) {
			continue
		}
		var features []int
		rest, err := asn1.Unmarshal(ext.Value, &features)
		if err != nil || len(rest) != 0 {
			continue
		}
		for _, feature := range features {
			if feature == 5 {
				return true
			}
		}
	}
	return false
}

type asn1OCSPResponse struct {
	Status   asn1.Enumerated
	Response asn1OCSPResponseBytes `asn1:"explicit,tag:0,optional"`
}

type asn1OCSPResponseBytes struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type asn1BasicOCSPResponse struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certs              []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type asn1ResponseData struct {
	Version      int `asn1:"optional,default:0,explicit,tag:0"`
	ResponderID  asn1.RawValue
	ProducedAt   time.Time          `asn1:"generalized"`
	Responses    []asn1SingleResp
	Extensions   []pkix.Extension   `asn1:"optional,explicit,tag:1"`
}

type asn1SingleResp struct {
	CertID           asn1CertID
	CertStatus       asn1.RawValue
	ThisUpdate       time.Time        `asn1:"generalized"`
	NextUpdate       time.Time        `asn1:"optional,explicit,tag:0,generalized"`
	SingleExtensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type asn1CertID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type asn1RevokedInfo struct {
	RevocationTime   time.Time       `asn1:"generalized"`
	RevocationReason asn1.Enumerated `asn1:"optional,explicit,tag:0"`
}

type asn1SPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type ocspEvalResult struct {
	MustStapleRequired bool
	StaplePresent      bool
	StapleVerified     bool
	StapleFresh        bool
	StapleStatus       string
	RevocationTimeUnix int64
}

func evaluateOCSP(leaf *x509.Certificate, issuer *x509.Certificate, staple []byte, observedAt time.Time) ocspEvalResult {
	res := ocspEvalResult{
		MustStapleRequired: hasMustStapleExtension(leaf),
		StaplePresent:      len(staple) > 0,
		StapleStatus:       "none",
	}
	if len(staple) == 0 {
		return res
	}
	if len(staple) > maxOCSPStapleBytes {
		res.StapleStatus = "malformed"
		return res
	}
	if issuer == nil {
		res.StapleStatus = "issuer_unavailable"
		return res
	}

	var outer asn1OCSPResponse
	rest, err := asn1.Unmarshal(staple, &outer)
	if err != nil || len(rest) != 0 || outer.Status != 0 || !outer.Response.ResponseType.Equal(oidOCSPBasicResponse) {
		res.StapleStatus = "malformed"
		return res
	}

	var basic asn1BasicOCSPResponse
	rest, err = asn1.Unmarshal(outer.Response.Response, &basic)
	if err != nil || len(rest) != 0 {
		res.StapleStatus = "malformed"
		return res
	}

	sigAlg, ok := ocspSignatureAlgorithm(basic.SignatureAlgorithm.Algorithm)
	if !ok {
		res.StapleStatus = "unverified"
		return res
	}

	if !verifyOCSPSignature(issuer, basic, sigAlg, observedAt) {
		res.StapleStatus = "unverified"
		return res
	}

	var tbs asn1ResponseData
	rest, err = asn1.Unmarshal(basic.TBSResponseData.FullBytes, &tbs)
	if err != nil || len(rest) != 0 || len(tbs.Responses) == 0 {
		res.StapleStatus = "malformed"
		return res
	}

	issuerKeyBytes, ok := extractSPKIBitString(issuer.RawSubjectPublicKeyInfo)
	if !ok {
		res.StapleStatus = "unverified"
		return res
	}

	for _, single := range tbs.Responses {
		if !matchesCertID(single.CertID, leaf, issuer, issuerKeyBytes) {
			continue
		}
		// Require bounded freshness: thisUpdate <= observedAt <= nextUpdate.
		if single.ThisUpdate.IsZero() || single.NextUpdate.IsZero() ||
			observedAt.Before(single.ThisUpdate) || observedAt.After(single.NextUpdate) {
			res.StapleStatus = "stale"
			return res
		}
		res.StapleVerified = true
		res.StapleFresh = true

		if single.CertStatus.Class != asn1.ClassContextSpecific {
			res.StapleVerified = false
			res.StapleFresh = false
			res.StapleStatus = "malformed"
			return res
		}
		switch single.CertStatus.Tag {
		case 0:
			res.StapleStatus = "good"
		case 1:
			res.StapleStatus = "revoked"
			var info asn1RevokedInfo
			if _, parseErr := asn1.UnmarshalWithParams(single.CertStatus.FullBytes, &info, "tag:1"); parseErr == nil && !info.RevocationTime.IsZero() {
				res.RevocationTimeUnix = info.RevocationTime.UTC().Unix()
			}
		case 2:
			res.StapleStatus = "unknown_status"
		default:
			res.StapleVerified = false
			res.StapleFresh = false
			res.StapleStatus = "malformed"
		}
		return res
	}

	res.StapleStatus = "unverified"
	return res
}

func verifyOCSPSignature(issuer *x509.Certificate, basic asn1BasicOCSPResponse, sigAlg x509.SignatureAlgorithm, observedAt time.Time) bool {
	if issuer.CheckSignature(sigAlg, basic.TBSResponseData.FullBytes, basic.Signature.RightAlign()) == nil {
		return true
	}
	// Check delegated OCSP signing certificate (RFC 6960 §4.2.2.2).
	for i, raw := range basic.Certs {
		if i >= 4 {
			break
		}
		responder, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			continue
		}
		if !bytes.Equal(responder.RawIssuer, issuer.RawSubject) {
			continue
		}
		if observedAt.Before(responder.NotBefore) || observedAt.After(responder.NotAfter) {
			continue
		}
		hasOCSPSigning := false
		for _, eku := range responder.ExtKeyUsage {
			if eku == x509.ExtKeyUsageOCSPSigning {
				hasOCSPSigning = true
				break
			}
		}
		if !hasOCSPSigning {
			continue
		}
		if responder.CheckSignatureFrom(issuer) != nil {
			continue
		}
		if responder.CheckSignature(sigAlg, basic.TBSResponseData.FullBytes, basic.Signature.RightAlign()) == nil {
			return true
		}
	}
	return false
}

func matchesCertID(id asn1CertID, leaf, issuer *x509.Certificate, issuerKeyBytes []byte) bool {
	if id.SerialNumber == nil || leaf.SerialNumber == nil || id.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		return false
	}
	h, ok := ocspHash(id.HashAlgorithm.Algorithm)
	if !ok {
		return false
	}
	nameHasher := h()
	nameHasher.Write(issuer.RawSubject)
	if !bytes.Equal(id.IssuerNameHash, nameHasher.Sum(nil)) {
		return false
	}
	keyHasher := h()
	keyHasher.Write(issuerKeyBytes)
	return bytes.Equal(id.IssuerKeyHash, keyHasher.Sum(nil))
}

func extractSPKIBitString(rawSPKI []byte) ([]byte, bool) {
	var spki asn1SPKI
	rest, err := asn1.Unmarshal(rawSPKI, &spki)
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	return spki.PublicKey.RightAlign(), true
}

func ocspHash(oid asn1.ObjectIdentifier) (func() hash.Hash, bool) {
	switch {
	case oid.Equal(oidHashSHA1):
		return sha1.New, true
	case oid.Equal(oidHashSHA256):
		return sha256.New, true
	case oid.Equal(oidHashSHA384):
		return sha512.New384, true
	case oid.Equal(oidHashSHA512):
		return sha512.New, true
	default:
		return nil, false
	}
}

func ocspSignatureAlgorithm(oid asn1.ObjectIdentifier) (x509.SignatureAlgorithm, bool) {
	switch {
	case oid.Equal(oidSigSHA1WithRSA):
		return x509.SHA1WithRSA, true
	case oid.Equal(oidSigSHA256WithRSA):
		return x509.SHA256WithRSA, true
	case oid.Equal(oidSigSHA384WithRSA):
		return x509.SHA384WithRSA, true
	case oid.Equal(oidSigSHA512WithRSA):
		return x509.SHA512WithRSA, true
	case oid.Equal(oidSigECDSAWithSHA1):
		return x509.ECDSAWithSHA1, true
	case oid.Equal(oidSigECDSAWithSHA256):
		return x509.ECDSAWithSHA256, true
	case oid.Equal(oidSigECDSAWithSHA384):
		return x509.ECDSAWithSHA384, true
	case oid.Equal(oidSigECDSAWithSHA512):
		return x509.ECDSAWithSHA512, true
	case oid.Equal(oidSigPureEd25519):
		return x509.PureEd25519, true
	default:
		return x509.UnknownSignatureAlgorithm, false
	}
}

// Keep crypto imported cleanly if needed in future extensions.
var _ crypto.Hash
