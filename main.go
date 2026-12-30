// Independent verifier for the MMF PQ profile (MMF-PQ-HYBRID-1).
//
// Written from spec/drafts/mmf-pq-profile-proposal.md and the published
// vectors, not from the reference implementations. Verify-only: it does not
// sign, and it does not reimplement ML-DSA. The PQ primitive comes from
// github.com/cloudflare/circl, which neither implementation uses.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	profileHybrid   = "MMF-PQ-HYBRID-1"
	profileClassic  = "MMF-CLASSIC-1"
	ctxCredential   = "MMF-PQ-1/credential"
	ctxCheckpoint   = "MMF-PQ-1/checkpoint"
	reasonDowngrade = "PROFILE_DOWNGRADE"
	reasonEd25519   = "invalid ed25519 signature"
	reasonMldsa     = "invalid ml-dsa signature"
	reasonClassic   = "invalid signature"
	reasonValid     = "credential valid"
)

// canon renders a number the way the spec's canonical-number rule does.
// The vectors only exercise integral values, where the trailing .0 is dropped.
// A non-integral value has no vector, and is flagged as an ambiguity.
var ambiguities []string

func canon(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		if t == math.Trunc(t) && !math.IsInf(t, 0) {
			return strconv.FormatInt(int64(t), 10)
		}
		ambiguities = append(ambiguities, fmt.Sprintf("non-integral number %v has no canonical form in any vector", t))
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return strconv.FormatInt(i, 10)
		}
		if f, err := t.Float64(); err == nil {
			return canon(f)
		}
		return t.String()
	default:
		return fmt.Sprintf("%v", t)
	}
}

// lp is the spec's length-prefixed field encoding: byte length, colon, value,
// joined with a pipe.
func lp(fields ...string) string {
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = strconv.Itoa(len([]byte(f))) + ":" + f
	}
	return strings.Join(parts, "|")
}

func credentialPayload(hybrid bool, mandateID, agent, boundsHash string, expiresAt interface{}) string {
	if hybrid {
		return lp(profileHybrid, mandateID, agent, boundsHash, canon(expiresAt))
	}
	return lp(mandateID, agent, boundsHash, canon(expiresAt))
}

func checkpointPayload(headHash string, recordCount, timestamp interface{}) string {
	return lp(profileHybrid, "checkpoint", headHash, canon(recordCount), canon(timestamp))
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil
	}
	return b
}

func verifyPQ(pqPubHex, msg, ctx, pqSigHex string) bool {
	pubBytes := mustHex(pqPubHex)
	if len(pubBytes) == 0 {
		return false
	}
	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(pubBytes); err != nil {
		ambiguities = append(ambiguities, "pq_public_key does not parse as ML-DSA-87: "+err.Error())
		return false
	}
	return mldsa87.Verify(&pk, []byte(msg), []byte(ctx), mustHex(pqSigHex))
}

type result struct {
	id, kind        string
	wantValid       bool
	wantReason      string
	gotValid        bool
	gotReason       string
	matched         bool
}

func main() {
	// Path to a checkout of the vectors. Default matches the documented layout.
	root := "/tmp/mandata/spec"
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	vecDirs := []string{filepath.Join(root, "drafts", "vectors"), filepath.Join(root, "vectors")}

	var results []result

	for _, dir := range vecDirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		sort.Strings(files)
		for _, f := range files {
			base := filepath.Base(f)
			// Only the PQ files are in scope for this run.
			if !strings.HasPrefix(base, "pq-") {
				continue
			}
			raw, err := os.ReadFile(f)
			if err != nil {
				fmt.Printf("  read error %s: %v\n", base, err)
				continue
			}
			var items []map[string]interface{}
			if err := json.Unmarshal(raw, &items); err != nil {
				fmt.Printf("  parse error %s: %v\n", base, err)
				continue
			}
			for _, v := range items {
				r := runVector(v)
				r.id = str(v["id"])
				r.kind = str(v["kind"])
				results = append(results, r)
			}
		}
	}

	fmt.Printf("\n%-16s %-30s %-6s %-28s %-6s %-28s %s\n", "ID", "kind", "want", "want reason", "got", "got reason", "")
	for _, r := range results {
		mark := "MATCH"
		if !r.matched {
			mark = "DIVERGENCE"
		}
		fmt.Printf("%-16s %-30s %-6v %-28s %-6v %-28s %s\n",
			r.id, r.kind, r.wantValid, r.wantReason, r.gotValid, r.gotReason, mark)
	}

	ok, bad := 0, 0
	for _, r := range results {
		if r.matched {
			ok++
		} else {
			bad++
		}
	}
	fmt.Printf("\n  vectors run: %d   matched: %d   divergences: %d\n", len(results), ok, bad)
	if len(ambiguities) > 0 {
		fmt.Printf("\n  ambiguities:\n")
		seen := map[string]bool{}
		for _, a := range ambiguities {
			if !seen[a] {
				fmt.Printf("    - %s\n", a)
				seen[a] = true
			}
		}
	}
}

func str(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func obj(v interface{}) map[string]interface{} {
	if m, ok := v.(map[string]interface{}); ok {
		return m
	}
	return map[string]interface{}{}
}

func runVector(v map[string]interface{}) result {
	kind := str(v["kind"])
	exp := obj(v["expected"])
	r := result{}
	if b, ok := exp["valid"].(bool); ok {
		r.wantValid = b
	}
	r.wantReason = str(exp["reason"])

	switch kind {
	case "pq-credential-policy":
		r.gotValid, r.gotReason = verifyPolicy(obj(v["inputs"]))
	case "pq-hybrid-credential-signature":
		r.gotValid, r.gotReason = verifySignatureVector(v)
	case "pq-cross-verification":
		r.gotValid, r.gotReason = verifyCrossVector(v)
	default:
		r.gotValid, r.gotReason = false, "unsupported vector kind"
	}

	r.matched = r.gotValid == r.wantValid
	// A rejection for the wrong reason is a divergence, not a pass.
	if r.wantReason != "" && r.gotReason != r.wantReason {
		r.matched = false
	}
	return r
}

// verifyPolicy implements the policy layer: the profile requirement is checked
// before any signature, so a stripped PQ component is reported as a downgrade
// rather than as a bad signature.
func verifyPolicy(inputs map[string]interface{}) (bool, string) {
	art := obj(inputs["artifact"])
	ver := obj(inputs["verifier"])
	minProfile := str(ver["min_profile"])

	declared := str(art["profile"])
	hybrid := declared == profileHybrid
	hasPQ := str(art["pq_public_key"]) != "" && str(art["pq_signature"]) != ""

	if minProfile == profileHybrid && (!hybrid || !hasPQ) {
		return false, reasonDowngrade
	}

	msg := credentialPayload(hybrid, str(art["mandate_id"]), str(art["agent"]), str(art["bounds_hash"]), art["expires_at"])
	pub := mustHex(str(art["public_key"]))
	sig := mustHex(str(art["signature"]))
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig) {
		if hybrid {
			return false, reasonEd25519
		}
		return false, reasonClassic
	}
	if hybrid {
		if !verifyPQ(str(art["pq_public_key"]), msg, ctxCredential, str(art["pq_signature"])) {
			return false, reasonMldsa
		}
	}
	return true, reasonValid
}

// verifySignatureVector checks the known-answer signature vectors: the payload
// bytes, and each component's signature, against the keys the vector carries.
func verifySignatureVector(v map[string]interface{}) (bool, string) {
	exp := obj(v["expected"])
	in := obj(v["inputs"])

	msg := credentialPayload(true, str(in["mandate_id"]), str(in["agent"]), str(in["bounds_hash"]), in["expires_at"])
	if wantPayload := str(exp["payload_hex"]); wantPayload != "" {
		if hex.EncodeToString([]byte(msg)) != wantPayload {
			return false, "payload mismatch: constructed " + msg
		}
	}

	pub := mustHex(str(v["ed25519_public_key_hex"]))
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), mustHex(str(exp["ed25519_signature"]))) {
		return false, reasonEd25519
	}
	if !verifyPQ(str(v["mldsa87_public_key_hex"]), msg, ctxCredential, str(exp["mldsa87_signature_deterministic"])) {
		return false, reasonMldsa
	}
	return true, reasonValid
}

// verifyCrossVector checks a credential and a checkpoint signed by another
// implementation. The checkpoint carries only a PQ component.
func verifyCrossVector(v map[string]interface{}) (bool, string) {
	cred := obj(v["credential"])
	msg := credentialPayload(true, str(cred["mandate_id"]), str(cred["agent"]), str(cred["bounds_hash"]), cred["expires_at"])
	if pub := mustHex(str(cred["public_key"])); len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), mustHex(str(cred["signature"]))) {
		return false, reasonEd25519
	}
	if !verifyPQ(str(cred["pq_public_key"]), msg, ctxCredential, str(cred["pq_signature"])) {
		return false, reasonMldsa
	}

	cp := obj(v["checkpoint"])
	cpMsg := checkpointPayload(str(cp["head_hash"]), cp["record_count"], cp["timestamp"])
	if !verifyPQ(str(cp["pq_public_key"]), cpMsg, ctxCheckpoint, str(cp["pq_signature"])) {
		return false, reasonMldsa
	}
	return true, reasonValid
}
