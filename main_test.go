package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func TestGuardrailAllowlistBlocksProtectedTargets(t *testing.T) {
	bot := NewContainmentBot(nil, 5)
	for _, tc := range []struct {
		cloud  string
		target string
	}{
		{"aws", "break-glass-admin"},
		{"gcp", "terraform-admin@prod.iam.gserviceaccount.com"},
	} {
		rec := bot.handleAlert(context.Background(), AlertRequest{
			AlertID:  "alt-allowlist",
			Cloud:    tc.cloud,
			Playbook: PlaybookIdentity,
			Target:   tc.target,
			Reason:   "Suspicious login test",
		})
		if rec.Status != "BLOCKED_BY_GUARDRAIL" {
			t.Fatalf("expected BLOCKED_BY_GUARDRAIL for %s/%s, got %s (%s)", tc.cloud, tc.target, rec.Status, rec.Message)
		}
		t.Logf("[TEST 1] Protected allowlist blocked %s/%s -> %s", tc.cloud, tc.target, rec.Status)
	}
}

func TestBlastRadiusRateLimiter(t *testing.T) {
	bot := NewContainmentBot(nil, 2)
	if !bot.checkAndReserveRateLimit() || !bot.checkAndReserveRateLimit() {
		t.Fatal("first two actions should be permitted")
	}
	if bot.checkAndReserveRateLimit() {
		t.Fatal("third action should trip rate limiter")
	}
	t.Log("[TEST 2] Blast-radius rate limiter tripped on 3rd action/min")
}

func TestLiveMotoAWSContainment(t *testing.T) {
	if os.Getenv("AWS_ENDPOINT_URL") == "" {
		t.Setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:5000")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ec2Client, iamClient, err := loadAWSClients(ctx)
	if err != nil {
		t.Fatalf("loadAWSClients failed: %v", err)
	}

	bot := NewContainmentBot(map[string]CloudProvider{
		"aws": NewAWSProvider(ec2Client, iamClient),
	}, 5)
	bot.StartWorkers(ctx, 2)

	// 1. Setup compromised IAM user & active key in Moto
	username := fmt.Sprintf("dev-ci-bot-%d", time.Now().UnixNano())
	if _, err := iamClient.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(username)}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	keyOut, err := iamClient.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(username)})
	if err != nil {
		t.Fatalf("CreateAccessKey failed: %v", err)
	}
	keyID := aws.ToString(keyOut.AccessKey.AccessKeyId)

	resCh := make(chan IncidentRecord, 1)
	bot.jobsCh <- alertJob{
		ctx: ctx,
		req: AlertRequest{
			AlertID:  "alt-aws-iam",
			Cloud:    "aws",
			Playbook: PlaybookIdentity,
			Target:   username,
			Reason:   "Key leaked in public repo",
		},
		resultCh: resCh,
	}
	iamRec := <-resCh
	if iamRec.Status != "CONTAINED" {
		t.Fatalf("expected CONTAINED, got %s (%s)", iamRec.Status, iamRec.Message)
	}

	keysCheck, err := iamClient.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(username)})
	if err != nil || len(keysCheck.AccessKeyMetadata) != 1 || keysCheck.AccessKeyMetadata[0].Status != iamtypes.StatusTypeInactive {
		t.Fatalf("expected key %s to be Inactive, got %+v (err=%v)", keyID, keysCheck, err)
	}
	if _, err := iamClient.GetUserPolicy(ctx, &iam.GetUserPolicyInput{
		UserName:   aws.String(username),
		PolicyName: aws.String("IR-Quarantine-DenyAll"),
	}); err != nil {
		t.Fatalf("expected IR-Quarantine-DenyAll policy attached: %v", err)
	}
	t.Logf("[TEST 3] AWS IAM contained %s -> key %s Inactive + DenyAll attached", username, keyID)

	// 2. Launch 2 EC2 instances in Moto: compromised + ir:protected=true
	runA, err := ec2Client.RunInstances(ctx, &ec2.RunInstancesInput{
		ImageId:      aws.String("ami-12345678"),
		InstanceType: ec2types.InstanceTypeT3Micro,
		MinCount:     aws.Int32(1),
		MaxCount:     aws.Int32(1),
	})
	if err != nil {
		t.Fatalf("RunInstances A failed: %v", err)
	}
	instA := aws.ToString(runA.Instances[0].InstanceId)

	runB, err := ec2Client.RunInstances(ctx, &ec2.RunInstancesInput{
		ImageId:      aws.String("ami-12345678"),
		InstanceType: ec2types.InstanceTypeT3Micro,
		MinCount:     aws.Int32(1),
		MaxCount:     aws.Int32(1),
		TagSpecifications: []ec2types.TagSpecification{
			{
				ResourceType: ec2types.ResourceTypeInstance,
				Tags:         []ec2types.Tag{{Key: aws.String("ir:protected"), Value: aws.String("true")}},
			},
		},
	})
	if err != nil {
		t.Fatalf("RunInstances B failed: %v", err)
	}
	instB := aws.ToString(runB.Instances[0].InstanceId)

	resChA := make(chan IncidentRecord, 1)
	bot.jobsCh <- alertJob{
		ctx: ctx,
		req: AlertRequest{
			AlertID:  "alt-aws-ec2-a",
			Cloud:    "aws",
			Playbook: PlaybookInstance,
			Target:   instA,
			Reason:   "Outbound C2 beacon detected",
		},
		resultCh: resChA,
	}
	if ec2RecA := <-resChA; ec2RecA.Status != "CONTAINED" {
		t.Fatalf("expected CONTAINED for %s, got %s (%s)", instA, ec2RecA.Status, ec2RecA.Message)
	}

	descA, err := ec2Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{instA}})
	if err != nil {
		t.Fatalf("DescribeInstances failed: %v", err)
	}
	sgs := descA.Reservations[0].Instances[0].SecurityGroups
	if len(sgs) != 1 || aws.ToString(sgs[0].GroupName) != QuarantineSGName {
		t.Fatalf("expected instance %s isolated in %s, got %+v", instA, QuarantineSGName, sgs)
	}
	sgDesc, err := ec2Client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{
		GroupIds: []string{aws.ToString(sgs[0].GroupId)},
	})
	if err != nil || len(sgDesc.SecurityGroups[0].IpPermissionsEgress) != 0 {
		t.Fatalf("expected 0 egress rules on quarantine SG, got %+v (err=%v)", sgDesc, err)
	}
	t.Logf("[TEST 4] AWS EC2 %s quarantined into zero-egress %s", instA, QuarantineSGName)

	resChB := make(chan IncidentRecord, 1)
	bot.jobsCh <- alertJob{
		ctx: ctx,
		req: AlertRequest{
			AlertID:  "alt-aws-ec2-b",
			Cloud:    "aws",
			Playbook: PlaybookInstance,
			Target:   instB,
			Reason:   "False positive alert on protected node",
		},
		resultCh: resChB,
	}
	if ec2RecB := <-resChB; ec2RecB.Status != "BLOCKED_BY_GUARDRAIL" {
		t.Fatalf("expected BLOCKED_BY_GUARDRAIL for protected %s, got %s", instB, ec2RecB.Status)
	}
	t.Logf("[TEST 5] AWS protected EC2 %s untouched -> BLOCKED_BY_GUARDRAIL", instB)
}

func TestGCPContainmentPlaybooks(t *testing.T) {
	var mu sync.Mutex
	saKeyDisabled := false
	firewallCreated := false
	vmTags := map[string][]string{
		"gce-web-01":     {"http-server", "allow-ssh"},
		"gce-db-primary": {"postgres-internal"},
	}

	mockGCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/serviceAccounts/dev-sa@demo-gcp.iam.gserviceaccount.com/keys"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"name":     "projects/demo-gcp/serviceAccounts/dev-sa@demo-gcp.iam.gserviceaccount.com/keys/key-999",
						"keyType":  "USER_MANAGED",
						"disabled": saKeyDisabled,
					},
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/keys/key-999:disable"):
			saKeyDisabled = true
			_ = json.NewEncoder(w).Encode(map[string]any{"disabled": true})

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/global/firewalls/"+gcpQuarantineFirewall):
			if !firewallCreated {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": gcpQuarantineFirewall})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/global/firewalls"):
			firewallCreated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"name": gcpQuarantineFirewall})

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/instances/gce-web-01"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   "gce-web-01",
				"labels": map[string]string{"env": "staging"},
				"tags":   map[string]any{"items": vmTags["gce-web-01"], "fingerprint": "fp-web-1"},
			})

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/instances/gce-db-primary"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   "gce-db-primary",
				"labels": map[string]string{"ir-protected": "true"},
				"tags":   map[string]any{"items": vmTags["gce-db-primary"], "fingerprint": "fp-db-1"},
			})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/instances/gce-web-01/setTags"):
			var body struct {
				Items       []string `json:"items"`
				Fingerprint string   `json:"fingerprint"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Fingerprint != "fp-web-1" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			vmTags["gce-web-01"] = body.Items
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "DONE"})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockGCP.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	gcpProvider := NewGCPProvider("demo-gcp", "us-central1-a", mockGCP.URL, mockGCP.URL, "mock-token")
	bot := NewContainmentBot(map[string]CloudProvider{"gcp": gcpProvider}, 5)
	bot.StartWorkers(ctx, 2)

	// 1. Disable compromised GCP Service Account key
	resSA := make(chan IncidentRecord, 1)
	bot.jobsCh <- alertJob{
		ctx: ctx,
		req: AlertRequest{
			AlertID:  "alt-gcp-sa",
			Cloud:    "gcp",
			Playbook: PlaybookIdentity,
			Target:   "dev-sa@demo-gcp.iam.gserviceaccount.com",
			Reason:   "GCP Service Account key leaked",
		},
		resultCh: resSA,
	}
	saRec := <-resSA
	if saRec.Status != "CONTAINED" || !saKeyDisabled {
		t.Fatalf("expected GCP SA key disabled, got status=%s disabled=%v msg=%s", saRec.Status, saKeyDisabled, saRec.Message)
	}
	t.Log("[TEST 6a] GCP Service Account key-999 disabled via :disable")

	// 2. Quarantine compromised GCE instance via deny-egress firewall + setTags
	resVM := make(chan IncidentRecord, 1)
	bot.jobsCh <- alertJob{
		ctx: ctx,
		req: AlertRequest{
			AlertID:  "alt-gcp-vm",
			Cloud:    "gcp",
			Playbook: PlaybookInstance,
			Target:   "gce-web-01",
			Reason:   "Crypto-miner detected on GCE VM",
		},
		resultCh: resVM,
	}
	vmRec := <-resVM
	if vmRec.Status != "CONTAINED" || !firewallCreated || len(vmTags["gce-web-01"]) != 1 || vmTags["gce-web-01"][0] != gcpQuarantineTag {
		t.Fatalf("expected GCE VM quarantined, got status=%s fw=%v tags=%v msg=%s", vmRec.Status, firewallCreated, vmTags["gce-web-01"], vmRec.Message)
	}
	t.Logf("[TEST 6b] GCP VM gce-web-01 quarantined -> firewall=%s tags=%v", gcpQuarantineFirewall, vmTags["gce-web-01"])

	// 3. Respect ir-protected=true label on GCE database VM
	resDB := make(chan IncidentRecord, 1)
	bot.jobsCh <- alertJob{
		ctx: ctx,
		req: AlertRequest{
			AlertID:  "alt-gcp-db",
			Cloud:    "gcp",
			Playbook: PlaybookInstance,
			Target:   "gce-db-primary",
			Reason:   "False positive alert on protected DB",
		},
		resultCh: resDB,
	}
	if dbRec := <-resDB; dbRec.Status != "BLOCKED_BY_GUARDRAIL" {
		t.Fatalf("expected BLOCKED_BY_GUARDRAIL for protected GCE VM, got %s", dbRec.Status)
	}
	t.Log("[TEST 6c] GCP protected VM gce-db-primary untouched -> BLOCKED_BY_GUARDRAIL")
}
