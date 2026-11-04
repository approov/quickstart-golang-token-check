package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	//approov "approov-module"
	approov "approov-module"

	dotenv "github.com/joho/godotenv"
)

type SuccessResponse struct {
	Message string `json:"message"`
}

func helloHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("hellow server")
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(http.StatusOK)
	json.NewEncoder(response).Encode(SuccessResponse{Message: "Hello, World!"})
}

func unprotectedHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("Unprotected server")
	response.WriteHeader(http.StatusOK)
}

func approovStateHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("approov state")
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(http.StatusOK)
	data := map[string]bool{"approovEnabled": true}
	json.NewEncoder(response).Encode(data)
}

func tokenCheckHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("Token check")
	response.WriteHeader(http.StatusOK)
}

func approovTokenBindingHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("Approov token binding")
	response.WriteHeader(http.StatusOK)
}

func approovTokenDoubleBindingHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("Approov token double binding")
	response.WriteHeader(http.StatusOK)
}

func messageSigningHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("Message signing")
	response.WriteHeader(http.StatusOK)
}

func contentDigestHandler(response http.ResponseWriter, request *http.Request) {
	log.Println("Content digest")
	response.WriteHeader(http.StatusOK)
}

func startServer() {
	httpPort, exists := os.LookupEnv("HTTP_PORT")
	if !exists {
		httpPort = "8088"
	}
	secret, exists := os.LookupEnv("BASE64SECRET")
	if !exists {
		log.Fatal("BASE64SECRET environment variable is not set")
	}
	policy, _ := approov.NewPolicyManager(approov.EndpointPolicy{}, true)
	policy.AddRoute("GET", "/unprotected", approov.EndpointPolicy{Public: true})
	policy.AddRoute("GET", "/approov-state", approov.EndpointPolicy{Public: true})
	policy.AddRoute("GET", "/token-binding", approov.EndpointPolicy{BindingHeaders: []string{"Authorization"}})
	policy.AddRoute("GET", "/token-double-binding", approov.EndpointPolicy{BindingHeaders: []string{"Authorization", "SessionId"}})
	policy.AddRoute("*", "/message-signing", approov.EndpointPolicy{RequireSigning: true})
	policy.AddRoute("POST", "/content-digest", approov.EndpointPolicy{ContentDigest: true})

	// output errors
	approov.EnableOutputError()

	log.Println("Server listening on http://localhost:" + httpPort)

	// err := http.ListenAndServe(":"+httpPort, http.DefaultServeMux)
	err := http.ListenAndServe(":"+httpPort, approov.Middleware(secret, policy)(http.DefaultServeMux))
	if err != nil {
		log.Fatal("Server Error: " + err.Error())
	}
}

func init() {
	// loads values from .env file into the host system environment
	err := dotenv.Load()

	if err != nil {
		log.Fatal("Rename the .env.example file to .env and try again.")
	}
}

func main() {

	http.HandleFunc("/unprotected", unprotectedHandler)
	http.HandleFunc("/approov-state", approovStateHandler)
	http.HandleFunc("/token-check", tokenCheckHandler)
	http.HandleFunc("/token-binding", approovTokenBindingHandler)
	http.HandleFunc("/token-double-binding", approovTokenDoubleBindingHandler)
	http.HandleFunc("/message-signing", messageSigningHandler)
	http.HandleFunc("/content-digest", contentDigestHandler)

	startServer()

}
