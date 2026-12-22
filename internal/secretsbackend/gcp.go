// Podplane <https://podplane.dev>
// Copyright The Podplane Authors
// SPDX-License-Identifier: Apache-2.0

package secretsbackend

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	secretmanagerpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
)

// GCPSecretManagerBackend stores keys in Google Secret Manager.
type GCPSecretManagerBackend struct {
	name, projectID, location string
	client                    *secretmanager.Client
}

// NewGCPSecretManagerBackend creates a Google Secret Manager backend. With a
// location, it uses regional secrets, which only that location's regional
// endpoint serves.
func NewGCPSecretManagerBackend(ctx context.Context, name, projectID, location string) (*GCPSecretManagerBackend, error) {
	var opts []option.ClientOption
	if location != "" {
		opts = append(opts, option.WithEndpoint("secretmanager."+location+".rep.googleapis.com:443"))
	}
	c, err := secretmanager.NewClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return &GCPSecretManagerBackend{name: name, projectID: projectID, location: location, client: c}, nil
}

// ProviderName returns the configured provider name.
func (g *GCPSecretManagerBackend) ProviderName() string { return g.name }

// ProviderKind returns the CSI provider kind.
func (g *GCPSecretManagerBackend) ProviderKind() string { return "gcp" }

// parent returns the Google Secret Manager parent resource.
func (g *GCPSecretManagerBackend) parent() string {
	if g.location != "" {
		return fmt.Sprintf("projects/%s/locations/%s", g.projectID, g.location)
	}
	return fmt.Sprintf("projects/%s", g.projectID)
}

// secretName returns the Google Secret Manager secret resource name.
func (g *GCPSecretManagerBackend) secretName(id string) string { return g.parent() + "/secrets/" + id }

// versionName returns the latest version resource name for id.
func (g *GCPSecretManagerBackend) versionName(id string) string {
	return g.secretName(id) + "/versions/latest"
}

// Create creates a new secret and initial version. If the version can't be
// added, it deletes the empty secret it just created and returns that error.
func (g *GCPSecretManagerBackend) Create(ctx context.Context, ks Keyspace, key string, value []byte, binary bool) (Entry, error) {
	if err := ValidateValue(value, binary); err != nil {
		return Entry{}, err
	}
	id, err := ks.GCPSecretID(key)
	if err != nil {
		return Entry{}, err
	}
	secret := &secretmanagerpb.Secret{Labels: map[string]string{"podplane-cluster-prefix": ks.Prefix, "podplane-namespace": ks.Namespace, "podplane-binding": ks.BindingName}}
	if g.location == "" {
		// Regional secrets live only in their location and take no replication policy.
		secret.Replication = &secretmanagerpb.Replication{Replication: &secretmanagerpb.Replication_Automatic_{Automatic: &secretmanagerpb.Replication_Automatic{}}}
	}
	created, err := g.client.CreateSecret(ctx, &secretmanagerpb.CreateSecretRequest{Parent: g.parent(), SecretId: id, Secret: secret})
	if err != nil && grpcstatus.Code(err) != codes.AlreadyExists {
		return Entry{}, err
	}
	if err != nil {
		state, exists, statusErr := g.latestSecretVersionState(ctx, id)
		if statusErr != nil {
			return Entry{}, statusErr
		}
		if !exists {
			return Entry{}, fmt.Errorf("%w: secret %q is awaiting initialization; wait for its creator or stop its writers before administrative recovery", ErrAlreadyExists, key)
		}
		if state == secretmanagerpb.SecretVersion_DISABLED {
			return Entry{}, ArchivedError(key)
		}
		if state == secretmanagerpb.SecretVersion_DESTROYED {
			return Entry{}, fmt.Errorf("%w: secret %q retains destroyed history; explicitly destroy the secret before recreating it", ErrAlreadyExists, key)
		}
		return Entry{}, ErrAlreadyExists
	}
	// Only the creator of the secret object may initialize it. In particular,
	// an empty existing object may belong to a creator still adding its version.
	_, err = g.client.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{Parent: g.secretName(id), Payload: &secretmanagerpb.SecretPayload{Data: value}})
	if err != nil {
		if rollbackErr := g.rollbackCreate(ctx, id, created.GetEtag()); rollbackErr != nil {
			return Entry{}, fmt.Errorf("%w (secret %q was left awaiting initialization: rollback failed: %v)", err, key, rollbackErr)
		}
		return Entry{}, err
	}
	return Entry{Key: key, Status: StatusActive, BackendPath: id}, nil
}

// rollbackCreate deletes a secret object this backend just created but could
// not initialize, so it doesn't stay awaiting initialization forever. It runs
// even if ctx was cancelled, and the ETag stops it deleting a changed object.
func (g *GCPSecretManagerBackend) rollbackCreate(ctx context.Context, id, etag string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	return g.client.DeleteSecret(ctx, &secretmanagerpb.DeleteSecretRequest{Name: g.secretName(id), Etag: etag})
}

// Update adds a new secret version.
func (g *GCPSecretManagerBackend) Update(ctx context.Context, ks Keyspace, key string, value []byte, binary bool) (Entry, error) {
	if err := ValidateValue(value, binary); err != nil {
		return Entry{}, err
	}
	id, err := ks.GCPSecretID(key)
	if err != nil {
		return Entry{}, err
	}
	state, exists, err := g.latestSecretVersionState(ctx, id)
	if err != nil {
		return Entry{}, err
	}
	if !exists {
		return Entry{}, ErrNotFound
	}
	if state == secretmanagerpb.SecretVersion_DISABLED {
		return Entry{}, ArchivedError(key)
	}
	if state != secretmanagerpb.SecretVersion_ENABLED {
		return Entry{}, ErrNotFound
	}
	_, err = g.client.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{Parent: g.secretName(id), Payload: &secretmanagerpb.SecretPayload{Data: value}})
	if err != nil {
		return Entry{}, err
	}
	return Entry{Key: key, Status: StatusActive, BackendPath: id}, nil
}

// Read returns the latest Google Secret Manager value for operator-owned state.
func (g *GCPSecretManagerBackend) Read(ctx context.Context, ks Keyspace, key string) ([]byte, error) {
	id, err := ks.GCPSecretID(key)
	if err != nil {
		return nil, err
	}
	out, err := g.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: g.versionName(id)})
	if err != nil {
		if grpcstatus.Code(err) == codes.NotFound {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if out.Payload == nil {
		return nil, ErrNotFound
	}
	return append([]byte(nil), out.Payload.Data...), nil
}

// List lists Google Secret Manager secrets in a keyspace.
func (g *GCPSecretManagerBackend) List(ctx context.Context, ks Keyspace) ([]Entry, error) {
	prefix := strings.Join([]string{ks.Prefix, ks.Namespace, ks.BindingName}, "_") + "_"
	it := g.client.ListSecrets(ctx, &secretmanagerpb.ListSecretsRequest{Parent: g.parent()})
	out := []Entry{}
	for {
		s, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}
		id := s.Name[strings.LastIndex(s.Name, "/")+1:]
		if strings.HasPrefix(id, prefix) {
			key := strings.TrimPrefix(id, prefix)
			st := StatusActive
			state, exists, err := g.latestSecretVersionState(ctx, id)
			if err != nil {
				st = StatusUnknown
			} else if !exists || state == secretmanagerpb.SecretVersion_DESTROYED {
				continue
			} else if state == secretmanagerpb.SecretVersion_DISABLED {
				st = StatusArchived
			}
			out = append(out, Entry{Key: key, Status: st, BackendPath: id})
		}
	}
	return out, nil
}

// Archive disables all retained enabled versions, including latest. Keeping
// history disabled makes an archived logical key eligible for permanent destroy.
// Restore still enables only latest; historical selectors are not exposed.
func (g *GCPSecretManagerBackend) Archive(ctx context.Context, ks Keyspace, key string) error {
	id, err := ks.GCPSecretID(key)
	if err != nil {
		return err
	}
	versions, err := g.retainedVersions(ctx, id)
	if err != nil {
		return err
	}
	found := false
	for _, v := range versions {
		switch v.State {
		case secretmanagerpb.SecretVersion_ENABLED:
			if _, err := g.client.DisableSecretVersion(ctx, &secretmanagerpb.DisableSecretVersionRequest{Name: v.Name}); err != nil {
				return err
			}
			found = true
		case secretmanagerpb.SecretVersion_DISABLED:
			found = true
		}
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

// ArchiveAll archives every key in a keyspace.
func (g *GCPSecretManagerBackend) ArchiveAll(ctx context.Context, ks Keyspace) error {
	es, err := g.List(ctx, ks)
	if err != nil {
		return err
	}
	for _, e := range es {
		if err := g.Archive(ctx, ks, e.Key); err != nil {
			return err
		}
	}
	return nil
}

// Restore enables the latest secret version. It resolves the latest alias
// first and enables that version by its own name, guarded by its ETag, and
// leaves an already enabled version alone.
func (g *GCPSecretManagerBackend) Restore(ctx context.Context, ks Keyspace, key string) (Entry, error) {
	id, err := ks.GCPSecretID(key)
	if err != nil {
		return Entry{}, err
	}
	latest, err := g.client.GetSecretVersion(ctx, &secretmanagerpb.GetSecretVersionRequest{Name: g.versionName(id)})
	if err != nil {
		if grpcstatus.Code(err) == codes.NotFound {
			return Entry{}, ErrNotFound
		}
		return Entry{}, err
	}
	if latest.State != secretmanagerpb.SecretVersion_ENABLED {
		if _, err := g.client.EnableSecretVersion(ctx, &secretmanagerpb.EnableSecretVersionRequest{Name: latest.Name, Etag: latest.Etag}); err != nil {
			return Entry{}, err
		}
	}
	return Entry{Key: key, Status: StatusActive, BackendPath: id}, nil
}

// Destroy removes archived versions and their secret object so creation can start
// afresh. ETags fence stale object deletion and version restoration, but not new
// version additions; callers must stop and drain other writers before destroying.
func (g *GCPSecretManagerBackend) Destroy(ctx context.Context, ks Keyspace, key string) error {
	id, err := ks.GCPSecretID(key)
	if err != nil {
		return err
	}
	secret, err := g.client.GetSecret(ctx, &secretmanagerpb.GetSecretRequest{Name: g.secretName(id)})
	if err != nil {
		if grpcstatus.Code(err) == codes.NotFound {
			return ErrNotFound
		}
		return err
	}
	if secret.Etag == "" {
		return fmt.Errorf("cannot safely destroy secret %q without its ETag", key)
	}
	versions, err := g.retainedVersions(ctx, id)
	if err != nil {
		return err
	}
	if len(versions) == 0 {
		return fmt.Errorf("secret %q has no versions and may still be initializing; stop its writers before administrative recovery", key)
	}
	// Preflight the complete listing (including every page) before destroying
	// anything. An active key must leave all retained data unchanged.
	for _, v := range versions {
		if _, err := gcpDestroyVersion(v.State); err != nil {
			return err
		}
		if v.State == secretmanagerpb.SecretVersion_DISABLED && v.Etag == "" {
			return fmt.Errorf("cannot safely destroy a version of secret %q without its ETag", key)
		}
	}
	// The listed versions must belong to the object whose ETag we captured.
	// Otherwise we could destroy a replacement's versions before its delete fails.
	current, err := g.client.GetSecret(ctx, &secretmanagerpb.GetSecretRequest{Name: g.secretName(id)})
	if err != nil {
		return err
	}
	if current.Etag != secret.Etag {
		return fmt.Errorf("secret %q changed during destroy; inspect its current state before retrying", key)
	}
	for _, v := range versions {
		if v.State != secretmanagerpb.SecretVersion_DISABLED {
			continue
		}
		destroyed, err := g.client.DestroySecretVersion(ctx, &secretmanagerpb.DestroySecretVersionRequest{Name: v.Name, Etag: v.Etag})
		if err != nil {
			return err
		}
		if destroyed.State != secretmanagerpb.SecretVersion_DESTROYED {
			return fmt.Errorf("secret %q has a version pending destruction; wait for it to be destroyed before retrying", key)
		}
	}
	return g.client.DeleteSecret(ctx, &secretmanagerpb.DeleteSecretRequest{Name: g.secretName(id), Etag: secret.Etag})
}

// retainedVersions completes enumeration before callers mutate any versions.
// Sorting makes mutation order independent of provider listing order; retries
// skip versions that have already reached their target state.
func (g *GCPSecretManagerBackend) retainedVersions(ctx context.Context, id string) ([]*secretmanagerpb.SecretVersion, error) {
	vit := g.client.ListSecretVersions(ctx, &secretmanagerpb.ListSecretVersionsRequest{Parent: g.secretName(id)})
	var versions []*secretmanagerpb.SecretVersion
	for {
		v, err := vit.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if grpcstatus.Code(err) == codes.NotFound {
				return nil, ErrNotFound
			}
			return nil, err
		}
		versions = append(versions, v)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i].Name < versions[j].Name })
	return versions, nil
}

// gcpDestroyVersion permits permanent destroy only for archived/disabled versions.
func gcpDestroyVersion(state secretmanagerpb.SecretVersion_State) (bool, error) {
	switch state {
	case secretmanagerpb.SecretVersion_ENABLED:
		return false, ErrActive
	case secretmanagerpb.SecretVersion_DISABLED:
		return true, nil
	case secretmanagerpb.SecretVersion_DESTROYED:
		return false, nil
	default:
		return false, fmt.Errorf("cannot destroy a secret version with state %s", state)
	}
}

// DestroyAll deletes every key in a keyspace.
func (g *GCPSecretManagerBackend) DestroyAll(ctx context.Context, ks Keyspace) error {
	es, err := g.List(ctx, ks)
	if err != nil {
		return err
	}
	for _, e := range es {
		if err := g.Destroy(ctx, ks, e.Key); err != nil {
			return err
		}
	}
	return nil
}

// latestSecretVersionState returns the state of the version addressed by versions/latest.
func (g *GCPSecretManagerBackend) latestSecretVersionState(ctx context.Context, id string) (secretmanagerpb.SecretVersion_State, bool, error) {
	v, err := g.client.GetSecretVersion(ctx, &secretmanagerpb.GetSecretVersionRequest{Name: g.versionName(id)})
	if err != nil {
		if grpcstatus.Code(err) == codes.NotFound {
			return secretmanagerpb.SecretVersion_STATE_UNSPECIFIED, false, nil
		}
		return secretmanagerpb.SecretVersion_STATE_UNSPECIFIED, false, err
	}
	return v.State, true, nil
}
