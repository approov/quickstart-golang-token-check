package approov

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v3"
)

// account message signing secret
var AccountSigningSecret []byte = nil

// approov config file with keys
type ApproovConfig struct {
	DefaultPassJWKS JWKS           `json:"defaultPassJWKS"`
	PassJWKS        JWKS           `json:"passJWKS"`
	FailJWKS        JWKS           `json: failJWKS`
	Apis            map[string]API `json:"apis"`
}

type API struct {
	Kid string `json:"kid"`
	// IsPassKeyPresent bool   `json:"isPassKeyPresent"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

// all possible alg
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	K   string `json:"k,omitempty"`   // for HS256, HS384, HS512 and A256GCMKW (no yet)
	Crv string `json:"crv,omitempty"` // ES256, ES384, ES512
	X   string `json:"x,omitempty"`   // ES256, ES384, ES512
	Y   string `json:"y,omitempty"`   // ES256, ES384, ES512
	N   string `json:"n,omitempty"`   // RS256, RS384, RS512, PS256, PS384, PS512
	E   string `json:"e,omitempty"`   // RS256, RS384, RS512, PS256, PS384, PS512
}

var OutputError bool = false

type UniversalRequest struct {
	Method    string
	Path      string
	TargetUri string
	Headers   map[string][]string
	Body      []byte
}

// signature struct to hold the signature and its metadata
type ResolvedSignature struct {
	// signature
	Label             string //
	RawSingatureInput string // params
	SignatureBytes    []byte // without label signature
	SignatureInput    string //built message
	// metadata
	Metadata Metadata
}

// metadata struct to hold the metadata
type Metadata struct {
	Algorithm   string
	TimeCreated int
	TimeExpired int
}

// EndpointPolicy defines the specific rules for an endpoint
type EndpointPolicy struct {
	Public                bool     // Skip all Approov checks
	BindingHeaders        []string // Empty slice if binding is not required, most be lower case, e.g. "authorization"
	RequireInstallSigning bool     // True if message signing is mandatory
	InstallSigningLabel   string   // The label to look for in the Signature-Input header, "install" by default, most e lower case
	ContentDigest         bool     // True if content digest is required
	RequireAccountSigning bool     // True if account message signing is required
	AccountSigningLabel   string   // The label to look for in the Signature-Input header, "account" by default, most be lower case
}

// SecurityManager holds the compiled routes and the fallback default
type SecurityManager struct {
	defaultPolicy EndpointPolicy
	routes        map[Route]EndpointPolicy // Key: "METHOD", "path" or you can use method wildcard "*", "path"
}

type Route struct {
	Method string
	Path   string
}

// approov-result header structure
type ApproovResult struct {
	TokenResult                 string         `json:"tokenResult"`                 // PASS || ERROR
	TokenVerification           map[string]any `json:"tokenVerification"`           // []string || null
	BindnigResult               string         `json:"bindingResult"`               // PASS || ERROR
	AccountMessageSigningResult string         `json:"accountMessageSigningResult"` // PASS || ERROR
	InstallMessageSigningResult string         `json:"installMessageSigningResult"` // PASS || ERROR
	ContentDigest               string         `json:"contentDigest"`               // PASS || ERROR
}

var WriteError bool = false
var AnnotateMode bool = false

// initialise the middleware only fog GIN
func MiddlewareGIN(config ApproovConfig, sm *SecurityManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		//get policy
		policy := sm.GetPolicy(c.Request.Method, c.Request.URL.Path)
		var approov_result *ApproovResult
		if AnnotateMode {
			approov_result = &ApproovResult{TokenResult: "NOT_REQUIRED",
				TokenVerification:           nil,
				BindnigResult:               "NOT_REQUIRED",
				AccountMessageSigningResult: "NOT_REQUIRED",
				InstallMessageSigningResult: "NOT_REQUIRED",
				ContentDigest:               "NOT_REQUIRED"}
		}

		// if public skip approov verification
		if policy.Public {
			if AnnotateMode {
				approov_result_bytes, _ := json.Marshal(approov_result)
				c.Request.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
			}
			c.Next()
			return
		}
		// get token
		tokenStr := c.GetHeader("Approov-Token")

		claims, err := verifyApproovToken(tokenStr, config, time.Now().UTC())
		if AnnotateMode {
			approov_result.TokenResult = "PASS"
			approov_result.TokenVerification = claims
		}
		if err != nil {
			if OutputError {
				fmt.Printf("Approov token verification failed: %v\n", err)
			}
			if AnnotateMode {
				approov_result := ApproovResult{
					TokenResult:                 err.Error(),
					TokenVerification:           claims,
					BindnigResult:               "SKIPPED",
					AccountMessageSigningResult: "SKIPPED",
					InstallMessageSigningResult: "SKIPPED",
					ContentDigest:               "SKIPPED",
				}
				if err != errFAIL {
					approov_result_bytes, _ := json.Marshal(approov_result)
					c.Request.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
					c.Next()
					return
				}
			} else {
				// create a json response with the error message
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
				return
			}

		}
		norm_r := TransformRequestGIN(c)
		if len(policy.BindingHeaders) > 0 {
			ok, err := VerifyBinding(claims, norm_r, policy.BindingHeaders)
			if AnnotateMode {
				approov_result.BindnigResult = "PASS"
			}
			if !ok {
				if OutputError {
					fmt.Printf("Approov token verification failed: %v\n", err)
				}
				if AnnotateMode {
					approov_result.BindnigResult = err.Error()
					if err != errFAIL {
						approov_result_bytes, _ := json.Marshal(approov_result)
						c.Request.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
						c.Next()
						return
					}
				} else {
					// create a json response with the error message
					c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
					return
				}
			}
		}
		if policy.RequireInstallSigning {
			ok, err := VerifyMessageSigning(claims, norm_r, policy.InstallSigningLabel)
			if AnnotateMode {
				approov_result.InstallMessageSigningResult = "PASS"
			}
			if !ok {
				if OutputError {
					fmt.Printf("Approov token verification failed: %v\n", err)
				}
				if AnnotateMode {
					approov_result.InstallMessageSigningResult = err.Error()
					if err != errFAIL {
						approov_result_bytes, _ := json.Marshal(approov_result)
						c.Request.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
						c.Next()
						return
					}
				} else {
					// create a json response with the error message
					c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
					return
				}
			}
		}
		if policy.RequireAccountSigning {
			ok, err := VerifyAccountMessageSigning(claims, norm_r, policy.AccountSigningLabel)
			if AnnotateMode {
				approov_result.AccountMessageSigningResult = "PASS"
			}
			if !ok {
				if OutputError {
					fmt.Printf("Approov token verification failed: %v\n", err)
				}
				if AnnotateMode {
					approov_result.AccountMessageSigningResult = err.Error()
					if err != errFAIL {
						approov_result_bytes, _ := json.Marshal(approov_result)
						c.Request.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
						c.Next()
						return
					}
				} else {
					// create a json response with the error message
					c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
					return
				}
			}
		}

		if policy.ContentDigest {
			ok, err := ContentDigestMatch(norm_r)
			if AnnotateMode {
				approov_result.ContentDigest = "PASS"
			}
			if !ok {
				if OutputError {
					fmt.Printf("Approov token verification failed: %v\n", err)
				}
				if AnnotateMode {
					approov_result.ContentDigest = err.Error()
					if err != errFAIL {
						approov_result_bytes, _ := json.Marshal(approov_result)
						c.Request.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
						c.Next()
						return
					}
				} else {
					// create a json response with the error message
					c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
					return
				}
			}
		}
		if AnnotateMode {
			approov_result_bytes, _ := json.Marshal(approov_result)
			c.Request.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
		}
		c.Next()
	}
}

// transform the GIN request into a UniversalRequest
func TransformRequestGIN(r *gin.Context) *UniversalRequest {
	// Read the request body
	bodyBytes, err := io.ReadAll(r.Request.Body)
	r.Request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	if err != nil {
		bodyBytes = []byte{} // If reading fails, set bodyBytes to an empty slice
	}
	headers_transform := make(map[string][]string)
	for key, values := range r.Request.Header {
		lowerKey := strings.ToLower(key)
		headers_transform[lowerKey] = values
	}
	targetUri := resolveTargetURI_GIN(r)
	// Create a UniversalRequest struct
	universalReq := &UniversalRequest{
		Method:    r.Request.Method,
		Body:      bodyBytes,
		Headers:   headers_transform,
		TargetUri: targetUri,
		Path:      r.Request.URL.Path,
	}
	return universalReq
}

func resolveTargetURI_GIN(req *gin.Context) string {
	if req.Request.URL.IsAbs() {
		url, _ := req.Request.URL.Parse(req.Request.URL.String())
		return url.String()
	}

	scheme := "http"
	if req.Request.TLS != nil || req.Request.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%s", scheme, req.Request.Host, req.Request.URL.RequestURI())
}

// transfor the http.Request into a UniversalRequest
func TransformRequest(r *http.Request) *UniversalRequest {
	// read the request body
	bodyBytes, err := io.ReadAll(r.Body)
	// read the body
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	if err != nil {
		bodyBytes = []byte{} // If reading fails, set bodyBytes to an empty slice
	}
	// restore the io.ReadCloser to its original state
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	headers_transform := make(map[string][]string)
	// transform the headers to lower case
	for key, values := range r.Header {
		lowerKey := strings.ToLower(key)
		headers_transform[lowerKey] = values
	}
	// create proper target uri
	targetUri := resolveTargetURI(r)
	// create a UniversalRequest struct
	universalReq := &UniversalRequest{
		Method:    r.Method,
		Body:      bodyBytes,
		Headers:   headers_transform,
		TargetUri: targetUri,
		Path:      r.URL.Path,
	}

	return universalReq
}

// initialise the middleware
func Middleware(config ApproovConfig, sm *SecurityManager) func(http.Handler) http.Handler {

	// middleware
	return func(next http.Handler) http.Handler {
		// return a handler function that verifies the Approov token
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// check if the approov token in the request header is valid
			policy := sm.GetPolicy(r.Method, r.URL.Path)
			var approov_result *ApproovResult
			if AnnotateMode {
				approov_result = &ApproovResult{TokenResult: "NOT_REQUIRED",
					TokenVerification:           nil,
					BindnigResult:               "NOT_REQUIRED",
					AccountMessageSigningResult: "NOT_REQUIRED",
					InstallMessageSigningResult: "NOT_REQUIRED",
					ContentDigest:               "NOT_REQUIRED"}
			}
			if policy.Public {
				if AnnotateMode {
					approov_result_bytes, _ := json.Marshal(approov_result)
					r.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
				}
				// if the endpoint is public, skip the approov token verification
				next.ServeHTTP(w, r)
				return
			}
			// transform the request into a UniversalRequest
			tokenStr := r.Header.Get("Approov-Token")
			// check if token valid
			claims, err := verifyApproovToken(tokenStr, config, time.Now().UTC())
			if AnnotateMode {
				approov_result.TokenResult = "PASS"
				approov_result.TokenVerification = claims
			}
			if err != nil {
				// log the error
				if OutputError {
					log.Printf("Approov token verification failed: %v\n", err)
				}
				if AnnotateMode {
					approov_result = &ApproovResult{
						TokenResult:                 err.Error(),
						TokenVerification:           claims,
						BindnigResult:               "SKIPPED",
						AccountMessageSigningResult: "SKIPPED",
						InstallMessageSigningResult: "SKIPPED",
						ContentDigest:               "SKIPPED",
					}
					if err != errFAIL {
						approov_result_bytes, _ := json.Marshal(approov_result)
						r.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
						next.ServeHTTP(w, r)
						return
					}
				} else {
					// create a json response with the error message
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}

			}
			norm_r := TransformRequest(r)
			//check token-binding
			if len(policy.BindingHeaders) > 0 {
				ok, err := VerifyBinding(claims, norm_r, policy.BindingHeaders)
				if AnnotateMode {
					approov_result.BindnigResult = "PASS"
				}
				fmt.Println("token bindnig err: ", err)
				if !ok {
					// log the error
					if OutputError {
						log.Printf("Approov token binding failed: %v\n", err)
					}
					if AnnotateMode {
						approov_result.BindnigResult = err.Error()
						approov_result.AccountMessageSigningResult = "SKIPPED"
						approov_result.InstallMessageSigningResult = "SKIPPED"
						approov_result.ContentDigest = "SKIPPED"
						if err != errFAIL {
							approov_result_bytes, _ := json.Marshal(approov_result)
							r.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
							next.ServeHTTP(w, r)
							return
						}
					} else {
						// create a json response with the error message
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
				}
			}
			// account signature
			if policy.RequireAccountSigning {
				ok, err := VerifyAccountMessageSigning(claims, norm_r, policy.AccountSigningLabel)
				if AnnotateMode {
					approov_result.AccountMessageSigningResult = "PASS"
				}
				if !ok {
					// log the error
					if OutputError {
						log.Printf("Approov Account Message Signing verification failed: %v\n", err)
					}
					if AnnotateMode {
						approov_result.AccountMessageSigningResult = err.Error()
						approov_result.InstallMessageSigningResult = "SKIPPED"
						approov_result.ContentDigest = "SKIPPED"
						if err != errFAIL {
							approov_result_bytes, _ := json.Marshal(approov_result)
							r.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
							next.ServeHTTP(w, r)
							return
						}
					} else {
						// create a json response with the error message
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
				}
			}
			// check the message signing
			if policy.RequireInstallSigning {
				ok, err := VerifyMessageSigning(claims, norm_r, policy.InstallSigningLabel)
				if AnnotateMode {
					approov_result.InstallMessageSigningResult = "PASS"
				}
				if !ok {
					// log the error
					if OutputError {
						log.Printf("Approov Install Message Signing verification failed: %v\n", err)
					}
					if AnnotateMode {
						approov_result.InstallMessageSigningResult = err.Error()
						approov_result.ContentDigest = "SKIPPED"
						if err != errFAIL {
							approov_result_bytes, _ := json.Marshal(approov_result)
							r.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
							next.ServeHTTP(w, r)
							return
						}
					} else {
						// create a json response with the error message
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
				}
			}
			// check the content digest
			if policy.ContentDigest {
				ok, err := ContentDigestMatch(norm_r)
				if AnnotateMode {
					approov_result.ContentDigest = "PASS"
				}
				if !ok {
					// log the error
					if OutputError {
						log.Printf("Content-Digest verification failed: %v\n", err)
					}
					if AnnotateMode {
						approov_result.ContentDigest = err.Error()
						if err != errFAIL {
							approov_result_bytes, _ := json.Marshal(approov_result)
							r.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
							next.ServeHTTP(w, r)
							return
						}
					} else {
						// create a json response with the error message
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
				}
			}
			// continue the handler chain
			if AnnotateMode {
				approov_result_bytes, _ := json.Marshal(approov_result)
				r.Header.Add("approov-result", base64.StdEncoding.EncodeToString(approov_result_bytes))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// binding check
func VerifyBinding(claims map[string]any, r *UniversalRequest, bindingHeader []string) (bool, error) {
	// get the binding value from the request headers
	bindingValue, err := bindingValueForRequest(r, bindingHeader)
	if err != nil {
		return false, errINVALID
	}
	// check binding value
	if err := verifyApproovTokenBinding(claims, bindingValue); err != nil {
		return false, err
	}
	return true, nil
}

// enable output error
func EnableOutputError() {
	OutputError = true
}

func AnnotateModeEnable() {
	log.Println("Annotation mode is ON")
	AnnotateMode = true
}

// policy setting, use defaulPolicy = true for default settings for all endpoints (only approov token requiment)
func NewPolicyManager(settings EndpointPolicy, defaulPolicy bool) *SecurityManager {
	// Check if settings was left uninitialized / empty
	if defaulPolicy {
		{
			settings = EndpointPolicy{
				RequireInstallSigning: false,     // Only approval / signing required
				RequireAccountSigning: false,     // Only approval / signing required
				Public:                false,     // Defaults to false
				BindingHeaders:        nil,       // Defaults to nil
				ContentDigest:         false,     // Defaults to false
				InstallSigningLabel:   "install", // signing label
				AccountSigningLabel:   "account", // account signing label
			}
		}
		return &SecurityManager{
			defaultPolicy: settings,
			routes:        make(map[Route]EndpointPolicy),
		}
	}

	if settings.Public && (len(settings.BindingHeaders) > 0 || settings.RequireInstallSigning) {
		panic("approov: route cannot be public and require binding/signing")
	}
	return &SecurityManager{
		defaultPolicy: settings,
		routes:        make(map[Route]EndpointPolicy),
	}

}

func (sm *SecurityManager) AddMultipleRoutes(method string, paths []string, policy EndpointPolicy) {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "*" // any method
	}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if !strings.HasPrefix(p, "/") {
			panic("approov: path must start with a leading slash")
		}
		// the policy cannot be public and require binding/signing at the same time
		if policy.Public && (len(policy.BindingHeaders) > 0 || policy.RequireInstallSigning || policy.ContentDigest) {
			panic("approov: route cannot be public and require binding/signing")
		}
		if policy.RequireInstallSigning && policy.InstallSigningLabel == "" {
			policy.InstallSigningLabel = "install"
		}
		if policy.RequireAccountSigning && (len(AccountSigningSecret) == 0) {
			panic("approov: account signing is required but the account signing secret is not set, please add it")
		}
		if policy.RequireAccountSigning && policy.AccountSigningLabel == "" {
			policy.AccountSigningLabel = "account"
		}
		route := Route{Method: m, Path: strings.ToLower(p)}
		sm.routes[route] = policy

	}
}

// add route the policy, path should have format /<your-endpoint>, you can write "" instead of method to match any method
func (sm *SecurityManager) AddRoute(method string, path string, policy EndpointPolicy) {
	// normalize the path
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "*" // any method
	}
	p := strings.TrimSpace(path)
	if !strings.HasPrefix(p, "/") {
		panic("approov: path must start with a leading slash")
	}

	// the policy cannot be public and require binding/signing at the same time
	if policy.Public && (len(policy.BindingHeaders) > 0 || policy.RequireInstallSigning || policy.ContentDigest) {
		panic("approov: route cannot be public and require binding/signing")
	}
	// set default rule for signing label
	if policy.RequireInstallSigning && policy.InstallSigningLabel == "" {
		policy.InstallSigningLabel = "install"
	}
	if policy.RequireAccountSigning && (len(AccountSigningSecret) == 0) {
		panic("approov: account signing is required but the account signing secret is not set, please add it")
	}
	if policy.RequireAccountSigning && policy.AccountSigningLabel == "" {
		policy.AccountSigningLabel = "account"
	}
	// create a route
	route := Route{Method: m, Path: strings.ToLower(p)}
	sm.routes[route] = policy
}

func (sm *SecurityManager) GetPolicy(method string, path string) EndpointPolicy {
	m := strings.ToUpper(strings.TrimSpace(method))
	p := strings.ToLower(strings.TrimSpace(path))

	if policy, exists := sm.routes[Route{Method: m, Path: p}]; exists {
		return policy
	}

	if policy, exists := sm.routes[Route{Method: "*", Path: p}]; exists {
		return policy
	}

	return sm.defaultPolicy

}

// verify approov token binding
func verifyApproovTokenBinding(claims map[string]any, bindingValue string) error {
	// get pay claim from the approov token
	pay, ok := claims["pay"].(string)
	if !ok || !hasText(pay) {
		return errINAVALID_CLAIM
	}

	computed := hashBase64Std(bindingValue)
	expected := strings.TrimSpace(pay)
	// check if hash matches the expected value
	if hmac.Equal([]byte(computed), []byte(expected)) {
		return nil
	}

	return errINVALID
}

func hasText(value string) bool {
	return strings.TrimSpace(value) != ""
}

func hashBase64Std(value string) string {
	hash := sha256.Sum256([]byte(value))
	return base64.StdEncoding.EncodeToString(hash[:])
}

// extract the binding value from the request headers
func bindingValueForRequest(r *UniversalRequest, bindingHeader []string) (string, error) {
	var builder strings.Builder
	for _, headerName := range bindingHeader {
		value, err := extractSingleHeaderValue(r, headerName)
		if err != nil {
			return "", err
		}
		builder.WriteString(value)
	}
	return builder.String(), nil
}

// extract a single header value from the request headers
func extractSingleHeaderValue(r *UniversalRequest, name string) (string, error) {

	values := r.Headers[strings.ToLower(name)]
	if len(values) != 1 {
		return "", fmt.Errorf("header %s is missing, empty, or repeated", name)
	}
	value := strings.TrimSpace(values[0])
	if value == "" {
		return "", fmt.Errorf("header %s is missing, empty, or repeated", name)
	}
	return value, nil
}
func b64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	s = strings.TrimRight(s, "=")
	return base64.RawStdEncoding.DecodeString(s)
}
func mustB64(s string) ([]byte, error) {
	b, err := b64(s)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}
	return b, nil
}
func SetAccountSigningSecret(secret string) {
	var err2 error
	AccountSigningSecret, err2 = base64.StdEncoding.DecodeString(secret)
	if err2 != nil {
		panic("Failed to decode account signing secret: " + err2.Error())
	}
}

func Init(path string) ApproovConfig {
	data, err := loadEnvFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			panic("approov config file not found; relying on environment variables")
		} else {
			panic("Failed to load approov config: " + err.Error())
		}
	}
	return data
}

// initialise the approov secret from the config file and APPROOV_ACCOUNT_MESSAGE from .env file, if the secret is not set, account signing will be disabled
func InitDotEnv() ApproovConfig {
	data, err := loadEnvFile("approov-config.json")
	SetAccountSigningSecret(os.Getenv("APPROOV_ACCOUNT_MESSAGE"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			panic("approov-config.json file not found; relying on environment variables")
		} else {
			panic("Failed to load approov config: " + err.Error())
		}
	}
	return data
}

// load the approov secret from the config file
func loadEnvFile(path string) (ApproovConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ApproovConfig{}, fmt.Errorf("failed to read file: %w", err)
	}

	var config ApproovConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return ApproovConfig{}, fmt.Errorf("failed to parse config file: %w", err)
	}
	return config, nil

}

// find key set in the approov-config, if passKey true it will search passKey only, if false - fail
func findKeySet(config ApproovConfig, kid string, alg string, passKey bool) []JWK {
	var sets [][]JWK
	if passKey {
		if kid != "" {
			sets = [][]JWK{config.PassJWKS.Keys, config.DefaultPassJWKS.Keys}
		} else {
			sets = [][]JWK{config.DefaultPassJWKS.Keys}
		}
	} else {
		sets = [][]JWK{config.FailJWKS.Keys}
	}

	var found []JWK
	for _, keys := range sets {
		for _, k := range keys {
			if kid != "" && k.Kid != kid {
				continue
			}
			if k.Alg != alg {
				continue
			}
			found = append(found, k)
		}
	}
	return found
}

var allowedSigningAlgs = map[string]bool{
	"HS256": true, "HS384": true, "HS512": true,
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"A256GCMKW": true,
}

func convertJWKToJOSEKey(k JWK) (*jose.JSONWebKey, error) {
	raw, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(raw); err != nil {
		return nil, err
	}
	return &key, nil
}
func VerifyEncTokenSignature(candidates []JWK, token *jose.JSONWebEncryption) ([]byte, error) {
	var payload []byte
	for _, candidate := range candidates {
		joseKey, err := convertJWKToJOSEKey(candidate)

		if err != nil {
			return nil, fmt.Errorf("failed to convert JWK to JOSE key: %w", err)
		}
		payload, err = token.Decrypt(joseKey)

		if err != nil {
			return nil, fmt.Errorf("token signature: %v", err)
		}
	}
	if payload == nil {
		return nil, fmt.Errorf("token signature missmatch")
	}
	return payload, nil
}

// verify enc token signature
func verifyEncApproovToken(token *jose.JSONWebEncryption, config ApproovConfig, now time.Time) (map[string]any, error) {
	// does algorithm support
	if !allowedSigningAlgs[token.Header.Algorithm] {
		return nil, errINVALID_ALG
	}
	// find key in the approov-config file
	candidates := findKeySet(config, token.Header.KeyID, token.Header.Algorithm, true)
	if len(candidates) == 0 {
		return nil, errNO_KID
	}
	// verify signature
	payload, err := VerifyEncTokenSignature(candidates, token)
	if err != nil {
		// try to find again, in case that token was signed by failKey
		candidates := findKeySet(config, token.Header.KeyID, token.Header.Algorithm, false)
		if len(candidates) == 0 {
			return nil, errNO_KID
		}
		// Verify signature
		payload, err = VerifyEncTokenSignature(candidates, token)
		if err != nil {
			return nil, errINVALID_SIG
		}
		err = errFAIL
	}
	var claims map[string]any
	// decode token
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil && err != errFAIL {
		return nil, errINAVALID_CLAIM
	}
	// validate time
	if err := validateExpiration(claims, now); err != nil && err != errFAIL {
		return nil, err
	}
	// add alg and kid into claims (for case if annotate mode on)
	claims["alg"] = token.Header.Algorithm
	claims["kid"] = token.Header.KeyID

	return claims, err
}

// verify the approov token
func verifyApproovToken(reqToken string, config ApproovConfig, now time.Time) (map[string]any, error) {
	rawToken := strings.TrimSpace(reqToken)
	// no token
	if rawToken == "" {
		return nil, errNO_TOKEN
	}

	// check if token encrypted and verify it
	if strings.Count(rawToken, ".") == 4 {
		token, err := jose.ParseEncrypted(rawToken)
		if err != nil {
			return nil, errINVALID
		}
		// verify the enc token
		claims, err := verifyEncApproovToken(token, config, now)
		if err != nil && err != errFAIL {
			return nil, err
		}
		return claims, err
	}
	// parse token
	token, err := jose.ParseSigned(rawToken)

	if err != nil {
		return nil, errINVALID
	}
	// does token include signature
	if len(token.Signatures) != 1 {
		return nil, errINVALID_SIG
	}
	header := token.Signatures[0].Header
	alg := header.Algorithm
	// does algorithm support
	if !allowedSigningAlgs[alg] {
		return nil, errINVALID_ALG
	}

	candidates := findKeySet(config, header.KeyID, alg, true)
	if len(candidates) == 0 {
		return nil, errNO_KID
	}

	payload, err := VerifyTokenSignature(candidates, token)
	if err != nil {
		candidates := findKeySet(config, header.KeyID, alg, false)
		if len(candidates) == 0 {
			return nil, errNO_KID
		}
		payload, err = VerifyTokenSignature(candidates, token)
		if err != nil {
			return nil, errINVALID_SIG
		}
		err = errFAIL
	}
	var claims map[string]any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil && err != errFAIL {
		return nil, errINAVALID_CLAIM
	}
	// validate time
	if err := validateExpiration(claims, now); err != nil && err != errFAIL {
		return nil, err
	}
	claims["alg"] = header.Algorithm
	claims["kid"] = header.KeyID
	return claims, err
}

// verify signature
func VerifyTokenSignature(candidates []JWK, token *jose.JSONWebSignature) ([]byte, error) {
	var payload []byte
	for _, candidate := range candidates {
		joseKey, err := convertJWKToJOSEKey(candidate)

		if err != nil {
			return nil, fmt.Errorf("failed to convert JWK to JOSE key: %w", err)
		}
		payload, err = token.Verify(joseKey)
		if err != nil {
			// break
			return nil, fmt.Errorf("token signature: %v", err)
		}
	}
	if payload == nil {
		return nil, fmt.Errorf("token signature missmatch")
	}
	return payload, nil

}

func validateExpiration(claims map[string]any, now time.Time) error {
	expValue, ok := claims["exp"]
	if !ok {
		return errINAVALID_CLAIM
	}

	exp, err := parseNumericClaim(expValue)
	if err != nil {
		return errINAVALID_CLAIM
	}

	expiration := time.Unix(exp, 0)
	if !expiration.After(now) {
		return errEXPIRED
	}

	return nil
}

func parseNumericClaim(value any) (int64, error) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, fmt.Errorf("exp must be a JSON number")
	}
	return n.Int64()
}

// parse the ecdsa public key from base64
func ParseECDSAPublicKey(base64Key string) (*ecdsa.PublicKey, error) {
	// decode the base64 key
	derBytes, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return nil, fmt.Errorf("failed to decode: %w", err)
	}
	// ensure the is correct
	genericKey, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKIX public key: %v", err.Error())
	}
	// verify is key specific ECDSA
	pubKey, ok := genericKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is not an ECDSA public key")
	}

	return pubKey, nil
}

// parse the signature and signature input headers into a map
func parseDictionary(headerLines []string, label string) map[string]string {
	result := make(map[string]string)
	var entries []string
	// parse each line of the header
	for _, line := range headerLines {
		// if request have multiple entries separated by commas
		if strings.Contains(line, ",") {
			combined_ms := strings.Split(line, ",")
			for i := range combined_ms {
				strings.TrimSpace(combined_ms[i])
				if strings.Contains(strings.TrimSpace(combined_ms[i]), label) {
					entries = splitHeaderEntries(combined_ms[i])
				}
			}
		} else {
			entries = splitHeaderEntries(line)
		}

		for _, entry := range entries {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}

			label, val, found := strings.Cut(entry, "=")
			if found {
				result[strings.TrimSpace(label)] = strings.TrimSpace(val)
			}
		}
	}

	return result
}

// creates a proper target-uri request link
func resolveTargetURI(req *http.Request) string {
	if req.URL.IsAbs() {
		return req.URL.String()
	}

	scheme := "http"
	if req.TLS != nil || req.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s%s", scheme, req.Host, req.URL.RequestURI())
}

// build the signature recept
func BuildSignatureRecept(r *UniversalRequest, rawInputSig string) (string, error) {
	// extract the inner list of components
	innerListRegex := regexp.MustCompile(`\((.*?)\)`)
	componentRegex := regexp.MustCompile(`"([^"]+)"`)
	match := innerListRegex.FindStringSubmatch(rawInputSig)
	if len(match) < 2 {
		return "", fmt.Errorf("invalid signature input format")
	}
	compMatches := componentRegex.FindAllStringSubmatch(match[1], -1)
	var lines []string
	for _, m := range compMatches {
		comp := m[1]
		compLower := strings.ToLower(comp)
		var value string
		// added components out of rawInput
		switch compLower {
		case "@method":
			value = r.Method
		case "@target-uri":
			value = r.TargetUri
		default:
			vals := r.Headers[compLower]
			if vals == nil || len(vals) == 0 {
				return "", fmt.Errorf("header %q not found in request", comp)
			}
			value = strings.TrimSpace(vals[0])
		}
		lines = append(lines, fmt.Sprintf(`"%s": %s`, comp, value))
	}
	lines = append(lines, fmt.Sprintf(`"@signature-params": %s`, rawInputSig))
	return strings.Join(lines, "\n"), nil
}

// splitHeaderEntries splits by commas while ignoring commas inside quoted strings
func splitHeaderEntries(s string) []string {
	var entries []string
	var current strings.Builder
	inQuotes := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' && (i == 0 || s[i-1] != '\\') {
			inQuotes = !inQuotes
		}
		if ch == ',' && !inQuotes {
			entries = append(entries, current.String())
			current.Reset()
			continue
		}
		current.WriteByte(ch)
	}

	if current.Len() > 0 {
		entries = append(entries, current.String())
	}
	return entries
}

// find signatures, and return ready to verify siganture input and signature bytes
func FindSignature(r *UniversalRequest, targetLabelPrefix string) (*ResolvedSignature, error) {
	// fetch signature and signature input
	sigInputs := parseDictionary(r.Headers["signature-input"], targetLabelPrefix)
	sigs := parseDictionary(r.Headers["signature"], targetLabelPrefix)

	if len(sigInputs) == 0 || len(sigs) == 0 {
		return nil, fmt.Errorf("missing Signature or Signature-Input headers")
	}

	// matches spec label
	for label, inputVal := range sigInputs {
		if strings.HasPrefix(label, targetLabelPrefix) {
			sigVal, exists := sigs[label]
			if !exists {
				return nil, fmt.Errorf("found Signature-Input for %q but no matching Signature", label)
			}

			// Clean binary sequence delimiters (:base64:)
			sigClean := strings.Trim(sigVal, ":")
			sigByte, err := mustB64(sigClean)
			if err != nil {
				return nil, fmt.Errorf("failed to decode signature for %q: %w", label, err)
			}
			// build the signature input string for verification
			sigInputClean, err := BuildSignatureRecept(r, inputVal)
			if err != nil {
				return nil, fmt.Errorf("failed to build signature base for %q: %w", label, err)
			}
			// parse the metadata
			metadata, err := GetMetadata(inputVal)
			if err != nil {
				return nil, fmt.Errorf("failed to parse metadata for %q: %w", label, err)
			}
			// return all necessary data for signature and metadata verification
			return &ResolvedSignature{
				Label:             label,
				RawSingatureInput: inputVal,
				SignatureBytes:    sigByte,
				SignatureInput:    sigInputClean,
				Metadata:          metadata,
			}, nil
		}
	}

	return nil, fmt.Errorf("no signature found matching prefix %q", targetLabelPrefix)
}

// get metadata from the signature input
func GetMetadata(inputdata string) (Metadata, error) {
	clean := strings.Trim(inputdata, "; ")
	if clean == "" {
		return Metadata{}, fmt.Errorf("metadata is missing")
	}

	params := make(map[string]string)
	for _, part := range strings.Split(clean, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			// Remove surrounding quotes from strings like "ecdsa-p256-sha256"
			params[kv[0]] = strings.Trim(kv[1], `"`)
		}
	}

	alg, ok := params["alg"]
	if !ok {
		return Metadata{}, fmt.Errorf("signature input missing 'alg' parameter")
	}
	createdStr, ok := params["created"]
	if !ok {
		return Metadata{}, fmt.Errorf("signature input missing 'created' parameter")
	}
	expiresStr, ok := params["expires"]
	if !ok {
		return Metadata{}, fmt.Errorf("signature input missing 'expires' parameter")
	}

	createTime, err := strconv.Atoi(createdStr)
	if err != nil {
		return Metadata{}, fmt.Errorf("invalid 'created' value: %w", err)
	}
	expireTime, err := strconv.Atoi(expiresStr)
	if err != nil {
		return Metadata{}, fmt.Errorf("invalid 'expires' value: %w", err)
	}
	return Metadata{alg, createTime, expireTime}, nil
}

// get signatures
func verifyHandler(r *UniversalRequest, label string) (*ResolvedSignature, error) {
	// Look for a label matching "install" or your specific key
	sig, err := FindSignature(r, label)
	if err != nil {
		return sig, fmt.Errorf("signature verification failed: %w", err)
	}
	return sig, nil
}

// verify content digest
func ContentDigestMatch(r *UniversalRequest) (bool, error) {
	contentDigestHeaders, ok := r.Headers["content-digest"]
	if !ok || len(contentDigestHeaders) == 0 || strings.TrimSpace(contentDigestHeaders[0]) == "" {
		return false, errCONTENT_MISSING
	}

	bodyBytes := r.Body
	if len(bodyBytes) == 0 {
		return false, errCONTENT_MISSING
	}

	// Calculate the sha256 hash of the request body
	hash := sha256.Sum256(bodyBytes)
	hashB64 := base64.StdEncoding.EncodeToString(hash[:])

	// RFC 9530 / draft standard format: sha-256=:<base64-hash>:
	expectedDigest := "sha-256=:" + hashB64 + ":"
	if strings.TrimSpace(contentDigestHeaders[0]) != expectedDigest {
		return false, errINVALID
	}

	return true, nil
}

func keyFor(secret, did []byte) []byte {
	mac := hmac.New(sha512.New, secret)
	mac.Write(did)
	return mac.Sum(nil)
}

func hs256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// Verify account message signing
func VerifyAccountMessageSigning(claims map[string]any, r *UniversalRequest, label string) (bool, error) {
	// is message signing keu id in the approov token
	mskid, ok := claims["mskid"].(string)
	if !ok {
		return false, errMSKID_MISSING
	}
	// get device id
	raw_did, ok2 := claims["did"].(string)
	// device id must be base64
	did, err := mustB64(raw_did)
	if !ok2 || err != nil {
		return false, errDID_MISSING
	}
	// built message,and return
	sig, err := verifyHandler(r, label)
	if err != nil {
		return false, errSIGNATURE_MISSING
	}
	// validate time
	if sig.Metadata.TimeExpired < int(time.Now().Unix()) || sig.Metadata.TimeCreated > int(time.Now().Unix()) {
		return false, errEXPIRED
	}
	// verify algorithm
	if sig.Metadata.Algorithm != "hmac-sha256" {
		return false, errINVALID_SIG
	}
	// verify mskid
	if mskid != string(AccountSigningSecret)[0:len(mskid)] || (mskid == "") {
		return false, errMSKID_MISSING
	}
	// built key with account message signing secret and device id
	k := keyFor(AccountSigningSecret, did)
	// verify signature
	if !hmac.Equal(hs256(k, []byte(sig.SignatureInput)), sig.SignatureBytes) {
		return false, errINVALID_SIG
	}

	return true, nil
}

func VerifyMessageSigning(claims map[string]any, r *UniversalRequest, label string) (bool, error) {
	// is public key in the approov token
	ipkB64, ok := claims["ipk"].(string)
	if !ok {
		return false, errMISSING_IPK
	}
	// set the public key
	ipk, err := ParseECDSAPublicKey(ipkB64)
	if err != nil {
		return false, errMISSING_IPK
	}
	// get the signatures from the request
	sig, err := verifyHandler(r, label)
	if err != nil {
		return false, errSIGNATURE_MISSING
	}

	//Verify the time stamp of the signature
	if sig.Metadata.TimeExpired < int(time.Now().Unix()) || sig.Metadata.TimeCreated > int(time.Now().Unix()) {
		return false, errEXPIRED
	}

	// Verify the algorithm
	if sig.Metadata.Algorithm != "ecdsa-p256-sha256" {
		return false, errINVALID_ALG
	}

	// Verify the signature
	if len(sig.SignatureBytes) != 64 {
		return false, errINVALID_SIG
	}
	// create values for key components
	x := new(big.Int).SetBytes(sig.SignatureBytes[:32])
	y := new(big.Int).SetBytes(sig.SignatureBytes[32:])
	hash := sha256.Sum256([]byte(sig.SignatureInput))
	// verify the signature using ECDSA
	if !ecdsa.Verify(ipk, hash[:], x, y) {
		return false, errINVALID_SIG
	}
	return true, nil
}
