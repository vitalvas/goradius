//yake:skip-test
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"sync/atomic"
	"time"

	"go.vitalvas.com/goradius"
)

type advancedHandler struct{}

func (h *advancedHandler) ServeSecret(req goradius.SecretRequest) (goradius.SecretResponse, error) {
	fmt.Printf("[Secret] Request from %s\n", req.RemoteAddr)

	return goradius.SecretResponse{
		Secret: []byte("testing123"),
		UserData: map[string]string{
			"client":  req.RemoteAddr.String(),
			"nastype": "generic",
		},
	}, nil
}

func (h *advancedHandler) ServeRADIUS(req *goradius.Request) (goradius.Response, error) {
	fmt.Printf("[Handler] Processing %s from %s\n", req.Code().String(), req.RemoteAddr)

	// Get user information
	if userValues := req.GetAttribute("user-name"); len(userValues) > 0 {
		fmt.Printf("[Handler] User: %s\n", userValues[0].String())
	}

	resp := goradius.NewResponse(req)

	// Set appropriate response code based on request type
	switch req.Code() {
	case goradius.CodeAccessRequest:
		resp.SetCode(goradius.CodeAccessAccept)
	case goradius.CodeAccountingRequest:
		resp.SetCode(goradius.CodeAccountingResponse)
	}

	// Add response attributes
	if err := resp.SetAttributes(map[string][]any{
		"reply-message":           {"Access granted via advanced server"},
		"session-timeout":         {3600},
		"framed-ip-address":       {"192.0.2.100"},
		"erx-primary-dns":         {"8.8.8.8"},
		"erx-ingress-policy-name": {"premium-user-policy"},
	}); err != nil {
		return resp, fmt.Errorf("failed to set response attributes: %w", err)
	}

	return resp, nil
}

// Logging middleware
func loggingMiddleware(next goradius.Handler) goradius.Handler {
	return goradius.HandlerFunc(func(req *goradius.Request) (goradius.Response, error) {
		start := time.Now()

		fmt.Printf("[Middleware:Logging] >>> Request started: %s from %s\n",
			req.Code().String(), req.RemoteAddr)

		resp, err := next.ServeRADIUS(req)

		duration := time.Since(start)
		if err != nil {
			fmt.Printf("[Middleware:Logging] <<< Request failed in %v: %v\n", duration, err)
		} else {
			fmt.Printf("[Middleware:Logging] <<< Request completed in %v: %s\n",
				duration, resp.Code().String())
		}

		return resp, err
	})
}

// Attribute listing middleware
func attributeListMiddleware(next goradius.Handler) goradius.Handler {
	return goradius.HandlerFunc(func(req *goradius.Request) (goradius.Response, error) {
		attrs := req.ListAttributes()
		if len(attrs) > 0 {
			fmt.Printf("[Middleware:Attributes] Request contains: %v\n", attrs)

			// Print detailed attribute values
			for _, attrName := range attrs {
				values := req.GetAttribute(attrName)
				for i, val := range values {
					fmt.Printf("[Middleware:Attributes]   %s[%d] = %s (type: %s)\n",
						attrName, i, val.String(), val.DataType)
				}
			}
		}

		return next.ServeRADIUS(req)
	})
}

// Validation middleware
func validationMiddleware(next goradius.Handler) goradius.Handler {
	return goradius.HandlerFunc(func(req *goradius.Request) (goradius.Response, error) {
		// Validate User-Name is present for Access-Request
		if req.Code() == goradius.CodeAccessRequest {
			userValues := req.GetAttribute("user-name")
			if len(userValues) == 0 {
				fmt.Println("[Middleware:Validation] ERROR: user-name is required")
				// Return Access-Reject
				resp := goradius.NewResponse(req)
				resp.SetCode(goradius.CodeAccessReject)
				if err := resp.SetAttribute("reply-message", "user-name is required"); err != nil {
					return resp, fmt.Errorf("failed to set Reply-Message: %w", err)
				}
				return resp, nil
			}

			username := userValues[0].String()
			if len(username) == 0 {
				fmt.Println("[Middleware:Validation] ERROR: user-name cannot be empty")
				resp := goradius.NewResponse(req)
				resp.SetCode(goradius.CodeAccessReject)
				if err := resp.SetAttribute("reply-message", "user-name cannot be empty"); err != nil {
					return resp, fmt.Errorf("failed to set Reply-Message: %w", err)
				}
				return resp, nil
			}

			fmt.Printf("[Middleware:Validation] ✓ User-Name validated: %s\n", username)
		}

		return next.ServeRADIUS(req)
	})
}

// Statistics middleware
func statisticsMiddleware(next goradius.Handler) goradius.Handler {
	// Handlers run concurrently (one goroutine per packet), so the counters
	// must be atomic.
	var (
		totalRequests   atomic.Int64
		acceptedCount   atomic.Int64
		rejectedCount   atomic.Int64
		accountingCount atomic.Int64
	)

	return goradius.HandlerFunc(func(req *goradius.Request) (goradius.Response, error) {
		totalRequests.Add(1)

		resp, err := next.ServeRADIUS(req)

		if err == nil {
			switch resp.Code() {
			case goradius.CodeAccessAccept:
				acceptedCount.Add(1)
			case goradius.CodeAccessReject:
				rejectedCount.Add(1)
			case goradius.CodeAccountingResponse:
				accountingCount.Add(1)
			}
		}

		fmt.Printf("[Middleware:Stats] Total: %d | Accepted: %d | Rejected: %d | Accounting: %d\n",
			totalRequests.Load(), acceptedCount.Load(), rejectedCount.Load(), accountingCount.Load())

		return resp, err
	})
}

func main() {
	// Create server
	srv, err := goradius.NewServer(
		goradius.WithHandler(&advancedHandler{}),
	)
	if err != nil {
		log.Fatal(err)
	}

	// Add middlewares (order matters: the first added is the outermost)
	srv.Use(auditMiddleware(os.Stdout)) // Outermost: audit logging in JSON format
	srv.Use(loggingMiddleware)          // Logs everything
	srv.Use(statisticsMiddleware)       // Tracks statistics
	srv.Use(validationMiddleware)       // Validates requests
	srv.Use(attributeListMiddleware)    // Lists attributes (innermost before handler)

	// Create UDP listener
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 1812})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("=======================================================")
	fmt.Println("Advanced RADIUS Server with Middleware")
	fmt.Println("=======================================================")
	fmt.Println("Listening on :1812")
	fmt.Println("Middlewares enabled:")
	fmt.Println("  1. Audit - JSON audit logging to stdout")
	fmt.Println("  2. Logging - Logs all requests and responses")
	fmt.Println("  3. Statistics - Tracks request counts")
	fmt.Println("  4. Validation - Validates required attributes")
	fmt.Println("  5. Attribute List - Shows all request attributes")
	fmt.Println("=======================================================")

	transport := goradius.NewUDPTransport(conn)
	log.Fatal(srv.Serve(transport))
}
