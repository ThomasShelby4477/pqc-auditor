package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"

	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/evidence"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const maxProtectedHeader = 16 << 10

type protectedJOSE struct {
	alg, enc, kid string
}

func readProtected(encoded []byte) (protectedJOSE, bool) {
	var header protectedJOSE
	if len(encoded) == 0 || len(encoded) > maxProtectedHeader {
		return header, false
	}
	raw := make([]byte, base64.RawURLEncoding.DecodedLen(len(encoded)))
	defer clear(raw)
	n, err := base64.RawURLEncoding.Strict().Decode(raw, encoded)
	if err != nil {
		return header, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw[:n]))
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return header, false
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return header, false
		}
		seen[key] = true
		switch key {
		case "alg":
			err = decodeHeaderString(decoder, &header.alg)
		case "enc":
			err = decodeHeaderString(decoder, &header.enc)
		case "kid":
			err = decodeHeaderString(decoder, &header.kid)
		default:
			var discard json.RawMessage
			err = decoder.Decode(&discard)
			clear(discard)
		}
		if err != nil {
			return header, false
		}
	}
	closeObject, err := decoder.Token()
	if err != nil || closeObject != json.Delim('}') {
		return header, false
	}
	_, err = decoder.Token()
	return header, err == io.EOF && header.alg != "" && (!seen["enc"] || header.enc != "")
}

func decodeHeaderString(decoder *json.Decoder, destination *string) error {
	var value *string
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	if value == nil {
		return errNullHeader
	}
	*destination = *value
	return nil
}

var errNullHeader = errors.New("null protected JOSE header field")

func base64URLSegment(segment []byte, emptyOK bool) bool {
	if len(segment) == 0 {
		return emptyOK
	}
	var digit byte
	for _, ch := range segment {
		switch {
		case ch >= 'A' && ch <= 'Z':
			digit = ch - 'A'
		case ch >= 'a' && ch <= 'z':
			digit = ch - 'a' + 26
		case ch >= '0' && ch <= '9':
			digit = ch - '0' + 52
		case ch == '-':
			digit = 62
		case ch == '_':
			digit = 63
		default:
			return false
		}
	}
	switch len(segment) % 4 {
	case 1:
		return false
	case 2:
		return digit&15 == 0
	case 3:
		return digit&3 == 0
	default:
		return true
	}
}

func compactHeader(value []byte) (protectedJOSE, bool) {
	parts := bytes.SplitN(bytes.TrimSpace(value), []byte("."), 6)
	if len(parts) != 3 && len(parts) != 5 {
		return protectedJOSE{}, false
	}
	header, ok := readProtected(parts[0])
	if !ok || (len(parts) == 5) != (header.enc != "") {
		return protectedJOSE{}, false
	}
	if header.enc == "" {
		return header, base64URLSegment(parts[1], true) && base64URLSegment(parts[2], false)
	}
	directKey := header.alg == "dir" || header.alg == "ECDH-ES"
	return header, (len(parts[1]) == 0) == directKey &&
		base64URLSegment(parts[1], directKey) && base64URLSegment(parts[2], false) &&
		base64URLSegment(parts[3], true) && base64URLSegment(parts[4], false)
}

func (s *Scanner) joseObservations(data []byte, format string, capture evidence.Capture) []contracts.CryptoObservation {
	var result []contracts.CryptoObservation
	record := func(header protectedJOSE) {
		algorithms, ok := s.resolver.ResolveJOSE(header.alg, header.enc)
		if !ok {
			return
		}
		fields := contracts.JOSEHeaderEvidence{Format: "JWS", Algorithm: header.alg, Encryption: header.enc}
		if header.enc != "" {
			fields.Format = "JWE"
		}
		if header.kid != "" {
			hash := sha256.Sum256([]byte(header.kid))
			fields.KeyIDHash = hex.EncodeToString(hash[:])
		}
		for _, algorithm := range algorithms {
			raw := header.alg
			if header.enc != "" {
				raw += "/" + header.enc
			}
			id := fields.Format + ":" + strconv.Itoa(len(result))
			observation := capture.Observation(contracts.AssetAlgorithm, raw, algorithm, id)
			observation.JOSE = &fields
			result = append(result, observation)
		}
	}
	if format == "jose" {
		if header, ok := compactHeader(data); ok {
			record(header)
		}
	} else {
		var document any
		if json.Unmarshal(data, &document) == nil {
			walkJOSE(document, 0, record)
		}
	}
	return result
}

func walkJOSE(node any, depth int, record func(protectedJOSE)) {
	if depth >= 32 {
		return
	}
	switch value := node.(type) {
	case map[string]any:
		// Flattened JSON serialization with a protected JOSE header.
		if encoded, ok := value["protected"].(string); ok {
			if header, ok := readProtected([]byte(encoded)); ok && validJSONEnvelope(value, header) {
				record(header)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(value)) {
			child := value[key]
			switch key {
			case "jwt", "jws", "jwe", "token", "access_token", "id_token":
				if compact, ok := child.(string); ok {
					if header, ok := compactHeader([]byte(compact)); ok {
						record(header)
					}
				}
			}
			walkJOSE(child, depth+1, record)
		}
	case []any:
		for _, child := range value {
			walkJOSE(child, depth+1, record)
		}
	}
}

func validJSONEnvelope(object map[string]any, header protectedJOSE) bool {
	segment := func(name string, emptyOK bool) bool {
		value, ok := object[name].(string)
		return ok && base64URLSegment([]byte(value), emptyOK)
	}
	if header.enc == "" {
		return segment("payload", true) && segment("signature", false)
	}
	key, present := object["encrypted_key"]
	if header.alg == "dir" || header.alg == "ECDH-ES" {
		if present && key != "" {
			return false
		}
	} else if !segment("encrypted_key", false) {
		return false
	}
	return segment("iv", false) && segment("ciphertext", true) && segment("tag", false)
}
