package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

const (
	PlaybookIdentity = "COMPROMISED_IAM_KEY"
	PlaybookInstance = "COMPROMISED_INSTANCE"
	QuarantineSGName = "ir-quarantine-sg"
	DenyAllPolicyDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`
)

type CloudProvider interface {
	Name() string
	ContainIdentity(ctx context.Context, target string, dryRun bool) ([]string, error)
	IsInstanceProtected(ctx context.Context, target string) (bool, string, error)
	QuarantineInstance(ctx context.Context, target string, dryRun bool) ([]string, error)
}

type AWSProvider struct {
	ec2Client *ec2.Client
	iamClient *iam.Client
}

func NewAWSProvider(ec2Client *ec2.Client, iamClient *iam.Client) *AWSProvider {
	return &AWSProvider{ec2Client: ec2Client, iamClient: iamClient}
}

func (a *AWSProvider) Name() string {
	return "aws"
}

func (a *AWSProvider) ContainIdentity(ctx context.Context, username string, dryRun bool) ([]string, error) {
	keysOut, err := a.iamClient.ListAccessKeys(ctx, &iam.ListAccessKeysInput{
		UserName: aws.String(username),
	})
	if err != nil {
		return nil, fmt.Errorf("ListAccessKeys failed: %w", err)
	}

	var actions []string
	for _, k := range keysOut.AccessKeyMetadata {
		if k.Status == iamtypes.StatusTypeActive {
			if !dryRun {
				_, err := a.iamClient.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{
					UserName:    aws.String(username),
					AccessKeyId: k.AccessKeyId,
					Status:      iamtypes.StatusTypeInactive,
				})
				if err != nil {
					return actions, fmt.Errorf("UpdateAccessKey failed: %w", err)
				}
			}
			actions = append(actions, fmt.Sprintf("Disabled AWS IAM access key %s", aws.ToString(k.AccessKeyId)))
		}
	}

	if !dryRun {
		_, err := a.iamClient.PutUserPolicy(ctx, &iam.PutUserPolicyInput{
			UserName:       aws.String(username),
			PolicyName:     aws.String("IR-Quarantine-DenyAll"),
			PolicyDocument: aws.String(DenyAllPolicyDoc),
		})
		if err != nil {
			return actions, fmt.Errorf("PutUserPolicy failed: %w", err)
		}
	}
	actions = append(actions, "Attached inline DenyAll policy IR-Quarantine-DenyAll")
	return actions, nil
}

func (a *AWSProvider) IsInstanceProtected(ctx context.Context, instanceID string) (bool, string, error) {
	out, err := a.ec2Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
		InstanceIds: []string{instanceID},
	})
	if err != nil {
		return false, "", err
	}
	if len(out.Reservations) == 0 || len(out.Reservations[0].Instances) == 0 {
		return false, "", fmt.Errorf("instance %s not found", instanceID)
	}
	inst := out.Reservations[0].Instances[0]
	for _, tag := range inst.Tags {
		if aws.ToString(tag.Key) == "ir:protected" && strings.EqualFold(aws.ToString(tag.Value), "true") {
			return true, fmt.Sprintf("AWS instance %s carries tag ir:protected=true.", instanceID), nil
		}
	}
	return false, "", nil
}

func (a *AWSProvider) ensureQuarantineSG(ctx context.Context) (string, error) {
	vpcsOut, err := a.ec2Client.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{})
	if err != nil || len(vpcsOut.Vpcs) == 0 {
		return "", fmt.Errorf("DescribeVpcs failed: %w", err)
	}
	vpcID := aws.ToString(vpcsOut.Vpcs[0].VpcId)

	sgOut, err := a.ec2Client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{
		Filters: []ec2types.Filter{
			{Name: aws.String("group-name"), Values: []string{QuarantineSGName}},
			{Name: aws.String("vpc-id"), Values: []string{vpcID}},
		},
	})
	if err != nil {
		return "", fmt.Errorf("DescribeSecurityGroups failed: %w", err)
	}

	var sgID string
	var egressPerms []ec2types.IpPermission

	if len(sgOut.SecurityGroups) > 0 {
		sgID = aws.ToString(sgOut.SecurityGroups[0].GroupId)
		egressPerms = sgOut.SecurityGroups[0].IpPermissionsEgress
	} else {
		created, err := a.ec2Client.CreateSecurityGroup(ctx, &ec2.CreateSecurityGroupInput{
			GroupName:   aws.String(QuarantineSGName),
			Description: aws.String("Zero-trust IR quarantine group blocking all ingress and egress"),
			VpcId:       aws.String(vpcID),
		})
		if err != nil {
			return "", fmt.Errorf("CreateSecurityGroup failed: %w", err)
		}
		sgID = aws.ToString(created.GroupId)

		refreshed, err := a.ec2Client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{
			GroupIds: []string{sgID},
		})
		if err == nil && len(refreshed.SecurityGroups) > 0 {
			egressPerms = refreshed.SecurityGroups[0].IpPermissionsEgress
		}
	}

	if len(egressPerms) > 0 {
		_, err := a.ec2Client.RevokeSecurityGroupEgress(ctx, &ec2.RevokeSecurityGroupEgressInput{
			GroupId:       aws.String(sgID),
			IpPermissions: egressPerms,
		})
		if err != nil {
			return "", fmt.Errorf("RevokeSecurityGroupEgress failed: %w", err)
		}
	}

	return sgID, nil
}

func (a *AWSProvider) QuarantineInstance(ctx context.Context, instanceID string, dryRun bool) ([]string, error) {
	sgID, err := a.ensureQuarantineSG(ctx)
	if err != nil {
		return nil, err
	}
	if !dryRun {
		_, err := a.ec2Client.ModifyInstanceAttribute(ctx, &ec2.ModifyInstanceAttributeInput{
			InstanceId: aws.String(instanceID),
			Groups:     []string{sgID},
		})
		if err != nil {
			return nil, fmt.Errorf("ModifyInstanceAttribute failed: %w", err)
		}
	}
	return []string{
		fmt.Sprintf("Ensured zero-egress security group %s (%s)", QuarantineSGName, sgID),
		fmt.Sprintf("Isolated AWS instance %s into %s", instanceID, sgID),
	}, nil
}

type AlertRequest struct {
	AlertID  string `json:"alert_id"`
	Cloud    string `json:"cloud"`
	Playbook string `json:"playbook"`
	Target   string `json:"target"`
	Reason   string `json:"reason"`
	DryRun   bool   `json:"dry_run"`
}

type IncidentRecord struct {
	AlertID      string   `json:"alert_id"`
	Cloud        string   `json:"cloud"`
	Playbook     string   `json:"playbook"`
	Target       string   `json:"target"`
	Status       string   `json:"status"`
	ActionsTaken []string `json:"actions_taken"`
	Message      string   `json:"message"`
	TimestampUTC string   `json:"timestamp_utc"`
}

type alertJob struct {
	ctx      context.Context
	req      AlertRequest
	resultCh chan IncidentRecord
}

type ContainmentBot struct {
	providers        map[string]CloudProvider
	protectedAssets  map[string]bool
	maxActionsPerMin int
	mu               sync.RWMutex
	actionTimestamps []time.Time
	incidents        []IncidentRecord
	jobsCh           chan alertJob
}

func NewContainmentBot(providers map[string]CloudProvider, maxActionsPerMin int) *ContainmentBot {
	return &ContainmentBot{
		providers: providers,
		protectedAssets: map[string]bool{
			"break-glass-admin":                         true,
			"prod-deploy-bot":                           true,
			"prod-control-plane":                        true,
			"terraform-admin@prod.iam.gserviceaccount.com": true,
		},
		maxActionsPerMin: maxActionsPerMin,
		jobsCh:           make(chan alertJob, 64),
	}
}

func (b *ContainmentBot) StartWorkers(ctx context.Context, workers int) {
	for i := 0; i < workers; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-b.jobsCh:
					rec := b.handleAlert(job.ctx, job.req)
					job.resultCh <- rec
				}
			}
		}()
	}
}

func (b *ContainmentBot) checkAndReserveRateLimit() bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now().UTC()
	cutoff := now.Add(-1 * time.Minute)
	kept := b.actionTimestamps[:0]
	for _, ts := range b.actionTimestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	b.actionTimestamps = kept

	if len(b.actionTimestamps) >= b.maxActionsPerMin {
		return false
	}
	b.actionTimestamps = append(b.actionTimestamps, now)
	return true
}

func (b *ContainmentBot) recordIncident(rec IncidentRecord) IncidentRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.incidents = append(b.incidents, rec)
	return rec
}

func (b *ContainmentBot) handleAlert(ctx context.Context, req AlertRequest) IncidentRecord {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	cloudName := strings.ToLower(strings.TrimSpace(req.Cloud))
	if cloudName == "" {
		cloudName = "aws"
	}

	if b.protectedAssets[req.Target] {
		return b.recordIncident(IncidentRecord{
			AlertID:      req.AlertID,
			Cloud:        cloudName,
			Playbook:     req.Playbook,
			Target:       req.Target,
			Status:       "BLOCKED_BY_GUARDRAIL",
			ActionsTaken: []string{},
			Message:      fmt.Sprintf("Target %q is on the protected critical-asset allowlist.", req.Target),
			TimestampUTC: nowStr,
		})
	}

	provider, ok := b.providers[cloudName]
	if !ok || provider == nil {
		return b.recordIncident(IncidentRecord{
			AlertID:      req.AlertID,
			Cloud:        cloudName,
			Playbook:     req.Playbook,
			Target:       req.Target,
			Status:       "FAILED",
			ActionsTaken: []string{},
			Message:      fmt.Sprintf("Unsupported or unconfigured cloud provider %q.", cloudName),
			TimestampUTC: nowStr,
		})
	}

	if req.Playbook == PlaybookInstance {
		protected, tagReason, err := provider.IsInstanceProtected(ctx, req.Target)
		if err != nil {
			return b.recordIncident(IncidentRecord{
				AlertID:      req.AlertID,
				Cloud:        cloudName,
				Playbook:     req.Playbook,
				Target:       req.Target,
				Status:       "FAILED",
				ActionsTaken: []string{},
				Message:      fmt.Sprintf("Failed to inspect instance %q: %v", req.Target, err),
				TimestampUTC: nowStr,
			})
		}
		if protected {
			return b.recordIncident(IncidentRecord{
				AlertID:      req.AlertID,
				Cloud:        cloudName,
				Playbook:     req.Playbook,
				Target:       req.Target,
				Status:       "BLOCKED_BY_GUARDRAIL",
				ActionsTaken: []string{},
				Message:      tagReason,
				TimestampUTC: nowStr,
			})
		}
	}

	if !req.DryRun && !b.checkAndReserveRateLimit() {
		return b.recordIncident(IncidentRecord{
			AlertID:      req.AlertID,
			Cloud:        cloudName,
			Playbook:     req.Playbook,
			Target:       req.Target,
			Status:       "BLOCKED_BY_RATE_LIMIT",
			ActionsTaken: []string{},
			Message:      fmt.Sprintf("Blast-radius guardrail tripped: exceeded %d containment actions/min.", b.maxActionsPerMin),
			TimestampUTC: nowStr,
		})
	}

	var actions []string
	var err error

	switch req.Playbook {
	case PlaybookIdentity:
		actions, err = provider.ContainIdentity(ctx, req.Target, req.DryRun)
	case PlaybookInstance:
		actions, err = provider.QuarantineInstance(ctx, req.Target, req.DryRun)
	default:
		err = fmt.Errorf("unknown playbook %q", req.Playbook)
	}

	if err != nil {
		return b.recordIncident(IncidentRecord{
			AlertID:      req.AlertID,
			Cloud:        cloudName,
			Playbook:     req.Playbook,
			Target:       req.Target,
			Status:       "FAILED",
			ActionsTaken: actions,
			Message:      err.Error(),
			TimestampUTC: nowStr,
		})
	}

	status := "CONTAINED"
	if req.DryRun {
		status = "DRY_RUN"
	}

	return b.recordIncident(IncidentRecord{
		AlertID:      req.AlertID,
		Cloud:        cloudName,
		Playbook:     req.Playbook,
		Target:       req.Target,
		Status:       status,
		ActionsTaken: actions,
		Message:      req.Reason,
		TimestampUTC: nowStr,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func loadAWSClients(ctx context.Context) (*ec2.Client, *iam.Client, error) {
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	region := os.Getenv("AWS_DEFAULT_REGION")
	if region == "" {
		region = "us-east-1"
	}

	opts := []func(*config.LoadOptions) error{config.WithRegion(region)}
	if endpoint != "" {
		opts = append(opts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider("test", "test", ""),
		))
	}

	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, nil, err
	}

	ec2Client := ec2.NewFromConfig(cfg, func(o *ec2.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
	iamClient := iam.NewFromConfig(cfg, func(o *iam.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
	return ec2Client, iamClient, nil
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	ec2Client, iamClient, err := loadAWSClients(ctx)
	if err != nil {
		log.Fatalf("Failed to initialize AWS clients: %v", err)
	}

	providers := map[string]CloudProvider{
		"aws": NewAWSProvider(ec2Client, iamClient),
		"gcp": LoadGCPProviderFromEnv(),
	}

	bot := NewContainmentBot(providers, 5)
	bot.StartWorkers(ctx, 4)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		bot.mu.RLock()
		count := len(bot.incidents)
		bot.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":            "ok",
			"clouds_enabled":    []string{"aws", "gcp"},
			"incidents_handled": count,
		})
	})

	mux.HandleFunc("GET /guardrails", func(w http.ResponseWriter, r *http.Request) {
		bot.mu.RLock()
		var protected []string
		for k := range bot.protectedAssets {
			protected = append(protected, k)
		}
		recentActions := len(bot.actionTimestamps)
		bot.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"protected_assets":      protected,
			"max_actions_per_min":   bot.maxActionsPerMin,
			"recent_actions_in_min": recentActions,
		})
	})

	mux.HandleFunc("GET /incidents", func(w http.ResponseWriter, r *http.Request) {
		bot.mu.RLock()
		out := append([]IncidentRecord(nil), bot.incidents...)
		bot.mu.RUnlock()
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /alerts", func(w http.ResponseWriter, r *http.Request) {
		var req AlertRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AlertID == "" || req.Target == "" || req.Playbook == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "alert_id, playbook, and target are required"})
			return
		}

		resCh := make(chan IncidentRecord, 1)
		bot.jobsCh <- alertJob{ctx: r.Context(), req: req, resultCh: resCh}
		select {
		case rec := <-resCh:
			writeJSON(w, http.StatusOK, rec)
		case <-r.Context().Done():
			writeJSON(w, http.StatusGatewayTimeout, map[string]string{"error": "alert processing timed out"})
		}
	})

	srv := &http.Server{Addr: "127.0.0.1:8000", Handler: mux}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelShutdown()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Println("Multi-Cloud Go IR Containment Bot listening on http://127.0.0.1:8000 (AWS + GCP)")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("Server error: %v", err)
	}
}
