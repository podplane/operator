// Podplane <https://podplane.dev>
// Copyright The Podplane Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

// ProviderConfig contains the rendering settings for one CSI provider.
type ProviderConfig struct {
	Name string `json:"-"`    // Cluster-unique provider name from the providers map key.
	Kind string `json:"kind"` // Upstream Secrets Store CSI provider kind: aws, gcp, vault, openbao, or memory.

	// KeyPrefix partitions backend keys for this provider. Defaults to the
	// cluster ID when omitted.
	KeyPrefix string `json:"key_prefix,omitempty"`

	// AWS options
	ObjectType string `json:"object_type,omitempty"` // object type for secrets-store-csi-provider-aws.
	// for ObjectType, "secretsmanager" is the default, "ssmparameter" is for AWS Parameter Store.
	Region string `json:"region,omitempty"` // AWS region for provider API calls.
	// RecoveryWindowDays is how long an archived Secrets Manager secret stays
	// restorable: 7 to 30 days, or 0 for the AWS default of 30.
	RecoveryWindowDays int64 `json:"recovery_window_days,omitempty"`

	// GCP options
	ProjectID string `json:"project_id,omitempty"` // GCP project ID used in generated Secret Manager resource names.
	Location  string `json:"location,omitempty"`   // Optional GCP regional Secret Manager location.

	// Vault/OpenBao options
	Address      string `json:"address,omitempty"`       // Vault/OpenBao server address rendered into the SecretProviderClass.
	MountPath    string `json:"mount_path,omitempty"`    // Vault/OpenBao KV-v2 mount path. Defaults to secret.
	CACert       string `json:"ca_cert,omitempty"`       // Optional PEM CA bundle for the Vault/OpenBao endpoint.
	AuthPath     string `json:"auth_path,omitempty"`     // Vault/OpenBao Kubernetes auth mount path. Defaults to auth/kubernetes.
	OperatorRole string `json:"operator_role,omitempty"` // Vault/OpenBao role used by the operator service account. Defaults to podplane-operator.
}
