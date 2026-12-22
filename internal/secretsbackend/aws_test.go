// Podplane <https://podplane.dev>
// Copyright The Podplane Authors
// SPDX-License-Identifier: Apache-2.0

package secretsbackend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	sm "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// TestAWSWritesPreservePlaintext verifies text is unchanged and binary uses
// SecretBinary in Secrets Manager or base64 text in Parameter Store.
func TestAWSWritesPreservePlaintext(t *testing.T) {
	for _, provider := range []string{"secrets-manager", "parameter-store"} {
		for _, operation := range []string{"create", "update"} {
			t.Run(provider+"/"+operation, func(t *testing.T) {
				for _, tc := range writeTestValues() {
					writes := 0
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/x-amz-json-1.1")
						if r.Header.Get("X-Amz-Target") == "AmazonSSM.GetParameter" {
							_, _ = w.Write([]byte(`{"Parameter":{"Name":"key","Value":"old"}}`))
							return
						}
						var body map[string]any
						if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
							t.Error(err)
						}
						field := "SecretString"
						if tc.binary {
							field = "SecretBinary"
						}
						if provider == "parameter-store" {
							field = "Value"
							if body["Type"] != "SecureString" {
								t.Error("parameter must use SecureString")
							}
						}
						expected := string(tc.value)
						if tc.binary {
							expected = tc.stored
						}
						if body[field] != expected || (tc.binary && body["SecretString"] != nil) || (!tc.binary && body["SecretBinary"] != nil) {
							t.Error("provider payload changed plaintext bytes or used binary encoding")
						}
						writes++
						_, _ = w.Write([]byte(`{}`))
					}))
					cfg := aws.Config{Region: "test", Credentials: aws.AnonymousCredentials{}}
					var backend Backend = &AWSSecretsManagerBackend{client: sm.NewFromConfig(cfg, func(o *sm.Options) { o.BaseEndpoint = aws.String(server.URL) })}
					if provider == "parameter-store" {
						backend = &AWSParameterStoreBackend{client: ssm.NewFromConfig(cfg, func(o *ssm.Options) { o.BaseEndpoint = aws.String(server.URL) })}
					}
					write := backend.Create
					if operation == "update" {
						write = backend.Update
					}
					_, err := write(context.Background(), Keyspace{Prefix: "cluster", Namespace: "ns", BindingName: "binding"}, "key", tc.value, tc.binary)
					server.Close()
					if err != nil {
						t.Fatal(err)
					}
					if writes != 1 {
						t.Fatalf("writes = %d, want 1", writes)
					}
				}
			})
		}
	}
}

// TestAWSRestore checks restore only calls RestoreSecret for a secret that's
// scheduled for deletion, which is the only state AWS accepts it in.
func TestAWSRestore(t *testing.T) {
	tests := []struct {
		name     string
		describe string
		status   int
		restores int
		wantErr  error
	}{
		{"archived", `{"Name":"/cluster/ns/binding/key","DeletedDate":1767225600}`, http.StatusOK, 1, nil},
		{"active", `{"Name":"/cluster/ns/binding/key"}`, http.StatusOK, 0, nil},
		{"missing", `{"__type":"ResourceNotFoundException","message":"missing"}`, http.StatusBadRequest, 0, ErrNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			restores := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				switch target := r.Header.Get("X-Amz-Target"); {
				case strings.HasSuffix(target, ".DescribeSecret"):
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.describe))
				case strings.HasSuffix(target, ".RestoreSecret"):
					restores++
					_, _ = w.Write([]byte(`{}`))
				default:
					t.Errorf("unexpected request %s", target)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			cfg := aws.Config{Region: "test", Credentials: aws.AnonymousCredentials{}, RetryMaxAttempts: 1}
			backend := &AWSSecretsManagerBackend{client: sm.NewFromConfig(cfg, func(o *sm.Options) { o.BaseEndpoint = aws.String(server.URL) })}
			entry, err := backend.Restore(context.Background(), Keyspace{Prefix: "cluster", Namespace: "ns", BindingName: "binding"}, "key")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Restore returned %v, want %v", err, tc.wantErr)
			}
			if restores != tc.restores {
				t.Errorf("sent %d RestoreSecret requests, want %d", restores, tc.restores)
			}
			if err == nil && entry.Status != StatusActive {
				t.Errorf("Restore returned status %v, want active", entry.Status)
			}
		})
	}
}

// TestAWSArchiveRecoveryWindow checks archive asks AWS for the configured
// recovery window, and for 30 days when none is configured.
func TestAWSArchiveRecoveryWindow(t *testing.T) {
	for _, tc := range []struct{ configured, want int64 }{{0, 30}, {7, 7}} {
		backend, err := NewAWSSecretsManagerBackend(context.Background(), "aws", "test", tc.configured)
		if err != nil {
			t.Fatal(err)
		}
		var got any
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			got = body["RecoveryWindowInDays"]
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = w.Write([]byte(`{}`))
		}))
		cfg := aws.Config{Region: "test", Credentials: aws.AnonymousCredentials{}, RetryMaxAttempts: 1}
		backend.client = sm.NewFromConfig(cfg, func(o *sm.Options) { o.BaseEndpoint = aws.String(server.URL) })
		err = backend.Archive(context.Background(), Keyspace{Prefix: "cluster", Namespace: "ns", BindingName: "binding"}, "key")
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if got != float64(tc.want) {
			t.Errorf("configured %d: RecoveryWindowInDays = %v, want %d", tc.configured, got, tc.want)
		}
	}
}
