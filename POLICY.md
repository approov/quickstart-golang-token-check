# Approov Package Go Policy Configuration
  
Package uses a policy-based configuration to control how incoming requests are verified across your API.
  
  - Default Policy: A single general policy applies to every endpoint by default. Out of the box, this default policy checks only the Approov token. You can customize this default policy.
  - Endpoint Overrides: You can override the general policy for any specific HTTP method and route.
  
## Policy Parameters (approov.EndpointPolicy)
  
Configure both the default policy and route-specific overrides using the approov.EndpointPolicy struct:
  

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `Public` | `bool` | `false` | Set to `true` to skip all Approov checks for the endpoint. |
| `BindingHeaders` | `[]string` | `[]string{}` | Headers to bind to the Approov token (e.g., `[]string{"authorization"}`). Leave empty if token binding is not required.|
| `RequireSigning` | `bool` | `false` | Set to `true` to require HTTP message signing. |
| `SigningLabel` | `string` | `"install"` | The label to look for in the `Signature-Input`|
| `ContentDigest` | `bool` | `false` | Set to `true` to require and verify the request `Content-Digest` header. |

  
## Configuration Format
  
***1. Initialize the Policy Manager***

Create a policy manager with a default approov.EndpointPolicy. Passing an empty struct (approov.EndpointPolicy{}) configures the default behavior (Approov token check only).
  
```Go 
// Generate a policy manager using the default policy (Approov token check only)
policy, err := approov.NewPolicyManager(approov.EndpointPolicy{}, true)
if err != nil {
	log.Fatal(err)
}
```
(Optional) To change the global default for all endpoints, populate the fields inside the initial `approov.EndpointPolicy{}` struct.
  
***2. Customize Specific Endpoints***

  Use policy.AddRoute to define custom rules for individual endpoints:
```Go
policy.AddRoute("<METHOD>", "<ENDPOINT>", approov.EndpointPolicy{
// Add custom parameters here
})
```

(Optional) You can use `*` instead of method to allow any request methods

## Example Setup
  
```Go
package main


// initialization of policy manager with default policy  
policy, _ := approov.NewPolicyManager(approov.EndpointPolicy{}, true)

// add Public end point
policy.AddRoute("GET", "/unprotected", approov.EndpointPolicy{Public: true})

// add token-binding check to endpoint
policy.AddRoute("GET", "/token-binding", approov.EndpointPolicy{BindingHeaders: []string{"Authorization"}})

// add double token-binding check to endpoint
policy.AddRoute("GET", "/token-double-binding", approov.EndpointPolicy{BindingHeaders: []string{"Authorization", "SessionId"}})

// add message signing check to endpoint
policy.AddRoute("*", "/message-signing", approov.EndpointPolicy{RequireSigning: true})

// add content digest check to endpoint
policy.AddRoute("POST", "/content-digest", approov.EndpointPolicy{ContentDigest: true})
```
You can combine multiple checks for the same endpoint, for example:
```Go
policy, _ := approov.NewPolicyManager(approov.EndpointPolicy{}, true)

// add approv token, token-binding, content-digest and message signing check to endpoint
policy.AddRoute("POST", "/secure-endpoint", approov.EndpointPolicy{
    BindingHeaders: []string{"Authorization"},
    RequireSigning: true,
    ContentDigest:  true,
})
```
Here is example how to change the default policy for all endpoints:
```Go

policy, _ := approov.NewPolicyManager(approov.EndpointPolicy{
RequireSigning: false,      // Only approov token and signing required
}, true)

```


Important Information:
  
- Policy configuration is mandatory: You cannot start or run the Approov service without an initialized policy manager configuration.
- Public endpoints cannot have Approov checks: If Public is set to true, you cannot enable any other Approov checks (BindingHeaders, RequireSigning, or ContentDigest) on that endpoint.
