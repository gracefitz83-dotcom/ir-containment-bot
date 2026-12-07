package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const gcpQuarantineTag = "ir-quarantined"
const gcpQuarantineFirewall = "ir-quarantine-deny-egress"

type GCPProvider struct {
	projectID       string
	zone            string
	iamEndpoint     string
	computeEndpoint string
	bearerToken     string
	httpClient      *http.Client
}

func NewGCPProvider(projectID, zone, iamEndpoint, computeEndpoint, bearerToken string) *GCPProvider {
	if projectID == "" {
		projectID = "demo-gcp-project"
	}
	if zone == "" {
		zone = "us-central1-a"
	}
	if iamEndpoint == "" {
		iamEndpoint = "https://iam.googleapis.com"
	}
	if computeEndpoint == "" {
		computeEndpoint = "https://compute.googleapis.com"
	}
	return &GCPProvider{
		projectID:       projectID,
		zone:            zone,
		iamEndpoint:     strings.TrimRight(iamEndpoint, "/"),
		computeEndpoint: strings.TrimRight(computeEndpoint, "/"),
		bearerToken:     bearerToken,
		httpClient:      &http.Client{Timeout: 10 * time.Second},
	}
}

func LoadGCPProviderFromEnv() *GCPProvider {
	return NewGCPProvider(
		os.Getenv("GCP_PROJECT_ID"),
		os.Getenv("GCP_ZONE"),
		os.Getenv("GCP_IAM_ENDPOINT"),
		os.Getenv("GCP_COMPUTE_ENDPOINT"),
		os.Getenv("GCP_ACCESS_TOKEN"),
	)
}

func (g *GCPProvider) Name() string {
	return "gcp"
}

func (g *GCPProvider) doJSON(ctx context.Context, method, url string, reqBody any, out any) (int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if g.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+g.bearerToken)
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("GCP API %s %s returned HTTP %d: %s", method, url, resp.StatusCode, string(respBytes))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

type gcpServiceAccountKeysResp struct {
	Keys []struct {
		Name     string `json:"name"`
		KeyType  string `json:"keyType"`
		Disabled bool   `json:"disabled"`
	} `json:"keys"`
}

func (g *GCPProvider) ContainIdentity(ctx context.Context, serviceAccount string, dryRun bool) ([]string, error) {
	listURL := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts/%s/keys", g.iamEndpoint, g.projectID, serviceAccount)
	var keysResp gcpServiceAccountKeysResp
	if _, err := g.doJSON(ctx, http.MethodGet, listURL, nil, &keysResp); err != nil {
		return nil, fmt.Errorf("GCP ListServiceAccountKeys failed: %w", err)
	}

	var actions []string
	for _, k := range keysResp.Keys {
		if k.KeyType == "USER_MANAGED" && !k.Disabled {
			if !dryRun {
				disableURL := fmt.Sprintf("%s/v1/%s:disable", g.iamEndpoint, k.Name)
				if _, err := g.doJSON(ctx, http.MethodPost, disableURL, map[string]any{}, nil); err != nil {
					return actions, fmt.Errorf("GCP DisableServiceAccountKey failed: %w", err)
				}
			}
			actions = append(actions, fmt.Sprintf("Disabled GCP Service Account key %s", k.Name))
		}
	}
	if len(actions) == 0 {
		actions = append(actions, fmt.Sprintf("No active USER_MANAGED keys found on %s", serviceAccount))
	}
	return actions, nil
}

type gcpInstanceResp struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	Tags   struct {
		Items       []string `json:"items"`
		Fingerprint string   `json:"fingerprint"`
	} `json:"tags"`
}

func (g *GCPProvider) getInstance(ctx context.Context, instanceName string) (*gcpInstanceResp, error) {
	url := fmt.Sprintf("%s/compute/v1/projects/%s/zones/%s/instances/%s", g.computeEndpoint, g.projectID, g.zone, instanceName)
	var inst gcpInstanceResp
	if _, err := g.doJSON(ctx, http.MethodGet, url, nil, &inst); err != nil {
		return nil, err
	}
	return &inst, nil
}

func (g *GCPProvider) IsInstanceProtected(ctx context.Context, instanceName string) (bool, string, error) {
	inst, err := g.getInstance(ctx, instanceName)
	if err != nil {
		return false, "", fmt.Errorf("GCP GetInstance failed: %w", err)
	}
	if strings.EqualFold(inst.Labels["ir-protected"], "true") {
		return true, fmt.Sprintf("GCP instance %s carries label ir-protected=true.", instanceName), nil
	}
	return false, "", nil
}

func (g *GCPProvider) ensureQuarantineFirewall(ctx context.Context) error {
	fwURL := fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls/%s", g.computeEndpoint, g.projectID, gcpQuarantineFirewall)
	status, _ := g.doJSON(ctx, http.MethodGet, fwURL, nil, nil)
	if status == http.StatusOK {
		return nil
	}

	createURL := fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls", g.computeEndpoint, g.projectID)
	payload := map[string]any{
		"name":        gcpQuarantineFirewall,
		"description": "Zero-trust IR quarantine rule blocking all egress for compromised VMs",
		"direction":   "EGRESS",
		"priority":    100,
		"targetTags":  []string{gcpQuarantineTag},
		"denied": []map[string]any{
			{"IPProtocol": "all"},
		},
	}
	if _, err := g.doJSON(ctx, http.MethodPost, createURL, payload, nil); err != nil {
		return fmt.Errorf("GCP InsertFirewall failed: %w", err)
	}
	return nil
}

func (g *GCPProvider) QuarantineInstance(ctx context.Context, instanceName string, dryRun bool) ([]string, error) {
	inst, err := g.getInstance(ctx, instanceName)
	if err != nil {
		return nil, fmt.Errorf("GCP GetInstance failed: %w", err)
	}

	if !dryRun {
		if err := g.ensureQuarantineFirewall(ctx); err != nil {
			return nil, err
		}
		setTagsURL := fmt.Sprintf("%s/compute/v1/projects/%s/zones/%s/instances/%s/setTags", g.computeEndpoint, g.projectID, g.zone, instanceName)
		payload := map[string]any{
			"items":       []string{gcpQuarantineTag},
			"fingerprint": inst.Tags.Fingerprint,
		}
		if _, err := g.doJSON(ctx, http.MethodPost, setTagsURL, payload, nil); err != nil {
			return nil, fmt.Errorf("GCP SetTags failed: %w", err)
		}
	}

	return []string{
		fmt.Sprintf("Ensured GCP deny-all egress firewall %s", gcpQuarantineFirewall),
		fmt.Sprintf("Applied network tag %q (fingerprint %s) to GCP instance %s", gcpQuarantineTag, inst.Tags.Fingerprint, instanceName),
	}, nil
}
