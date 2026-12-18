package main

import (
	"log"
	"net/http"
	"os"

	approov "approov-module"

	"github.com/gin-gonic/gin"
	dotenv "github.com/joho/godotenv"
)

type SuccessResponse struct {
	Message string `json:"message"`
}

func unprotectedHandler(c *gin.Context) {
	log.Println("Unprotected server")
	c.Status(http.StatusOK)
}

func approovStateHandler(c *gin.Context) {
	log.Println("approov state")
	c.JSON(http.StatusOK, gin.H{"approovEnabled": true})
}

func tokenCheckHandler(c *gin.Context) {
	log.Println("Token check")
	c.Status(http.StatusOK)
}

func approovTokenBindingHandler(c *gin.Context) {
	log.Println("Approov token binding")
	c.Status(http.StatusOK)
}

func approovTokenDoubleBindingHandler(c *gin.Context) {
	log.Println("Approov token double binding")
	c.Status(http.StatusOK)
}

func accountMessageSigningHandler(c *gin.Context) {
	log.Println("Account message signing")
	c.Status(http.StatusOK)
}

func messageSigningHandler(c *gin.Context) {
	log.Println("Message signing")
	c.Status(http.StatusOK)
}

func contentDigestHandler(c *gin.Context) {
	log.Println("Content digest")
	c.Status(http.StatusOK)
}

func newApproovPolicy() *approov.SecurityManager {
	policy := approov.NewPolicyManager(approov.EndpointPolicy{AnnotateMode: false})
	policy.AddMultipleRoutes("GET", []string{"/unprotected", "/approov-state"}, approov.EndpointPolicy{Public: true})
	policy.AddRoute("GET", "/token-binding", approov.EndpointPolicy{BindingHeaders: []string{"Authorization"}})
	policy.AddRoute("GET", "/token-double-binding", approov.EndpointPolicy{BindingHeaders: []string{"Authorization", "SessionId"}})
	policy.AddRoute("*", "/message-signing", approov.EndpointPolicy{RequireInstallSigning: true})
	policy.AddRoute("POST", "/content-digest", approov.EndpointPolicy{ContentDigest: true})
	policy.AddRoute("GET", "/account-message-signing", approov.EndpointPolicy{RequireAccountSigning: true})
	return policy
}

func startServer(router *gin.Engine) {
	httpPort, exists := os.LookupEnv("HTTP_PORT")
	if !exists {
		httpPort = "8088"
	}

	log.Println("Server listening on http://localhost:" + httpPort)

	err := http.ListenAndServe(":"+httpPort, router)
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
	router := gin.Default()

	// must be registered before routes so it runs for each of them
	config := approov.InitDotEnv()
	// config := approov.Init("./test/test-approov-config.json")
	// approov.SetAccountSigningSecret("Z0J3RGlINXNlR0pKSFZIRTM5ZU1wUXl0YU1OWXpHZFI=")
	router.Use(approov.MiddlewareGIN(config, newApproovPolicy()))

	router.GET("/unprotected", unprotectedHandler)
	router.GET("/approov-state", approovStateHandler)
	router.Any("/token-check", tokenCheckHandler)
	router.GET("/token-binding", approovTokenBindingHandler)
	router.GET("/token-double-binding", approovTokenDoubleBindingHandler)
	router.Any("/message-signing", messageSigningHandler)
	router.POST("/content-digest", contentDigestHandler)
	router.GET("/account-message-signing", accountMessageSigningHandler)

	startServer(router)
}
